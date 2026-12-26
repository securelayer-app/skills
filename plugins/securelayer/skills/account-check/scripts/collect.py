"""The collector: runs the catalog's calls and returns the raw answers ("the evidence").

Three ways in, one format out:
- live: every call the catalog lists goes through the AWS CLI version 2, with fixed options,
  through one runner function (the tests inject a fake one);
- answers: an assistant with an AWS MCP server makes the calls, as AWS CLI commands (`call_aws`) or as a
  short Python program this script writes (`aws___run_script`), and saves the server's replies as they come. The same planning runs with a runner that reads those files (SavedAnswers) and starts no process.
  A call with no saved answer yet is not a failure: the run stops there and names it (AnswersMissing), and
  a call that depends on it is not planned before it is answered;
- replay: an evidence file is read back, and no process is started.

The collector makes no call the catalog does not list, and checks it: every command passes
ListedOnly, which reads it back against the catalog before the runner sees it. The identity
and the list of regions are calls of the catalog too (its `setup` section). A fan-out (one
call per bucket, per trail), its filter (only the rules whose event pattern names a source) and a
condition (list the buckets only when the account lock is not fully on, ask for the organisation's
policies only from its management account) are written in the catalog entry of the call (`for_each`,
its `where`, `skip_when_all_true`, `skip_unless_this_account`), never here. So is `keep`: the
fields of an answer the judge needs. A call that has it is written to the evidence with those
fields only, so what the check must never hold (an amount on the bill, a person's address) is
dropped before anything is written.

The evidence file (format version FORMAT_VERSION):

    {
      "format_version": 1,
      "account_id": "123456789012",        from the identity call
      "collected_at": "2026-11-20T09:00:00Z",
      "regions": ["eu-west-3", "us-east-1"],   the enabled regions, sorted; [] when unreadable
      "answers": [                          one per call made, in the catalog's order
        {
          "call": "service.what_is_read",  the catalog's call id
          "service": "service", "operation": "get-what-is-read",
          "region": null,                   null for a call of scope "global"
          "params": {},                     as given, placeholders filled in
          "status": "ok",                   "ok" | "absent" | "failed"
          "data": {...}                     ok: the CLI's JSON answer, untouched, or only the
                                            fields the call's `keep` names when it has one
        },
        {..., "status": "absent", "code": "NoSuchThing"},
                                            the thing asked for does not exist: an answer, not a failure
        {..., "status": "failed", "reason": "no_permission", "code": "AccessDenied",
              "message": "..."}             reason: one of common.REASONS; message capped.
                                            "organisation_policy": the role holds the permission and a
                                            policy of the account's organisation denies the call. A region that
                                            refuses the first regional read this way is not asked the other regional
                                            calls: they are stored, in their place, as failed with this reason,
                                            code null and a message beginning "not asked:", and no command is run
                                            "other", "the list was cut...": the answer still held a page
                                            mark (PAGE_MARKS): half a list is never stored as a whole one
      ]
    }

A call that could not be made because the call it depends on failed is stored once, as failed,
with that call's reason. The file may hold names and settings from the account: it stays on
the reader's machine and is not meant to be forwarded.
"""

import base64
import concurrent.futures
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import time

import common

FORMAT_VERSION = 1

FIXED_OPTIONS = ["--output", "json", "--no-cli-pager", "--cli-read-timeout", "20", "--cli-connect-timeout", "10"]
PROCESS_TIMEOUT = 120  # seconds, for one command with all its pages

# The words AWS uses for "there is more": an answer that still holds one, non-empty, was cut.
PAGE_MARKS = ("NextToken", "nextToken", "Marker", "NextMarker", "ContinuationToken", "LastEvaluatedTableName")
CUT_LIST = "the list was cut: AWS holds more than this answer shows"
AT_ONCE = 4  # regions, buckets or trails asked at the same time
MESSAGE_MAX = 300

# The answers route. WAITING marks a call with no saved answer while the run is planned: it never reaches the evidence.
WAITING = "waiting"
BATCH_MAX = 20  # commands the MCP server takes in one call
BATCHES_SHOWN = 5  # lists printed at once, so the assistant's terminal does not cut them
WRAPS_MAX = 12  # layers a client puts around an entry: a list of whole results, each with its text block, is eight
STARTED = "started.json"  # says the folder is the script's own, and when the run began
ANSWERS_HOURS = 6  # older saved answers no longer say what the account is today
NO_ANSWER = "no answer was saved for this call"
BAD_ANSWER = "the saved answer is not in the form the server sends"
# The two servers of the answers route: the open-source one takes AWS CLI commands, the one AWS manages takes Python.
CALL_AWS, RUN_SCRIPT = "call_aws", "run_script"
SCRIPT_MAX = 40  # calls in one program: the server's client gives up after about a minute
SCRIPTS_SHOWN = 2  # programs printed at once, for the same reason as BATCHES_SHOWN
SCRIPT_REPLY_MAX = 900000  # characters: a reply over 2 MB is refused whole, and 1 MB was seen to come back whole
# A report AWS sends as bytes, with this format beside it: the CLI prints its Content in base64, the MCP server as text.
_BYTES_REPORT = "text/csv"

_ERROR_CODE = re.compile(r"An error occurred \(([A-Za-z0-9._]+)\)")
_NO_PERMISSION = ("AccessDenied", "Unauthorized", "NotAuthorized", "AuthorizationError", "Forbidden")
# What AWS adds to a refusal when the role holds the permission and a policy of the account's
# organisation (a service control policy) denies the call, as it does for a region the
# organisation has closed. Read on a real account on 3 Dec 2026.
_ORGANISATION_POLICY = "explicit deny in a service control policy"
_SERVICE_OFF = ("OptInRequired", "SubscriptionRequired")
_TIMEOUT = ("RequestTimeout",)
# A value taken from an earlier answer goes on a command line only in this shape, so a name
# from the account can never be read as an option.
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+=,-]*$")
_PLACEHOLDER = re.compile(r"^\{(account_id|item(?:\.([A-Za-z0-9_]+))?)\}$")


class CollectError(Exception):
    """The run cannot go on. `kind` is the key of the sentence shown to the reader."""

    def __init__(self, kind, detail=""):
        super().__init__(kind + (": " + detail if detail else ""))
        self.kind = kind
        self.detail = detail


class NotSaved(Exception):
    """Raised by the SavedAnswers runner: this command has no saved answer yet."""


class AnswersMissing(Exception):
    """The calls the assistant has to make before the run can go on, as command lines, in the plan's order."""

    def __init__(self, commands):
        super().__init__("%d calls have no saved answer" % len(commands))
        self.commands = commands


def run_aws(argv, timeout):
    """The real runner: one AWS CLI process. Returns (exit code, stdout, stderr)."""
    done = subprocess.run(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False
    )
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


# The first-read rule lives in common.py, shared with the judge (a saved evidence file is judged by the same rule).
planned_calls = common.planned_calls
probe_call = common.probe_call


def _base(call, region, params):
    return {
        "call": call["id"],
        "service": call["service"],
        "operation": call["operation"],
        "region": region,
        "params": params,
    }


def _failed(call, region, params, reason, message, code=None):
    answer = _base(call, region, params)
    answer.update(status="failed", reason=reason, code=code, message=" ".join(message.split())[:MESSAGE_MAX])
    return answer


def _classify(code, stderr):
    if code and any(word in code for word in _NO_PERMISSION):
        return "organisation_policy" if _ORGANISATION_POLICY in stderr else "no_permission"
    if code and any(word in code for word in _SERVICE_OFF):
        return "service_off"
    if "Could not connect to the endpoint URL" in stderr:
        return "service_off"
    if (code and any(word in code for word in _TIMEOUT)) or "timeout on endpoint URL" in stderr:
        return "timeout"
    return "other"


def _command(call, region, params, global_region):
    argv = ["aws", call["service"], call["operation"]]
    for name, value in params.items():
        argv.append("--" + name)
        if isinstance(value, list):
            argv.extend(str(item) for item in value)
        elif value is not True:
            argv.append(str(value))
    return argv + ["--region", region or global_region] + FIXED_OPTIONS


def listed_command(catalog, argv, account_id, regions):
    """True when the command is one the catalog lists: its words, its options and its region.

    The collector builds every command from the catalog; this check reads the command back,
    word by word, the way the runner gets it. A value taken from an earlier answer must have the
    safe shape, the account id must be the one the identity call gave, and the region must be the
    one the call's scope allows.
    """
    if len(argv) < 3 or argv[0] != "aws":
        return False
    global_region = catalog["global_region"]
    for call in planned_calls(catalog):
        if [call["service"], call["operation"]] != list(argv[1:3]):
            continue
        words, at, fits = list(argv[3:]), 0, True
        for name, value in call["params"].items():
            if words[at : at + 1] != ["--" + name]:
                fits = False
                break
            at += 1
            if value is True:
                continue
            expected = [str(item) for item in value] if isinstance(value, list) else [str(value)]
            found = _PLACEHOLDER.match(value) if isinstance(value, str) else None
            given = words[at : at + len(expected)]
            if found and found.group(1) == "account_id":
                fits = given == [account_id] and isinstance(account_id, str)
            elif found:
                fits = len(given) == 1 and bool(_SAFE_VALUE.match(given[0]))
            else:
                fits = given == expected
            if not fits:
                break
            at += len(expected)
        if not fits or words[at : at + 1] != ["--region"] or words[at + 2 :] != FIXED_OPTIONS:
            continue
        region = words[at + 1]
        rule = call.get("for_each", {})
        scope = call["scope"]
        if rule and "region_field" not in rule:
            scope = next(source["scope"] for source in planned_calls(catalog) if source["id"] == rule["call"])
        if "region_field" in rule:
            allowed = bool(common.REGION.match(region))
        elif scope == "global":
            allowed = region == global_region
        else:
            allowed = region in regions
        if allowed:
            return True
    return False


class ListedOnly:
    """The runner behind the one gate: a command the catalog does not list never reaches it."""

    def __init__(self, catalog, runner):
        self.catalog = catalog
        self.runner = runner
        self.account_id = None
        self.regions = []

    def __call__(self, argv, timeout):
        if not listed_command(self.catalog, argv, self.account_id, self.regions):
            raise CollectError("call_not_listed", " ".join(str(word) for word in argv[:3]))
        return self.runner(argv, timeout)


def keep_only(data, paths):
    """The answer with only the fields `paths` name, everything else dropped.

    A path is the field names from the top, joined by dots; `Name[]` steps into each element of
    the list Name: "Things[].Parts[].Status". The last field keeps a text, a
    number, a true or false, or a list of those; a field that holds anything else is dropped.

    `Name{}`, on the last field only, keeps the key names of the map Name, sorted, as a list, and
    none of its values: a call that lists functions keeps "Variables{}" under each function's
    "Environment". The values are gone here, in memory, before anything is written.

    `Name?`, on the last field only, keeps whether Name holds a value, as true, and never the value: a
    call that lists instances keeps "PublicIpAddress?", so the evidence says an instance has a public
    address without holding the address. A field that is absent, null or empty is left out.

    `Name[Field=value]`, on the last field only, keeps the elements of the list Name whose Field holds
    exactly that text, each with its plain fields, and drops every other element: "Settings[Key=wanted]"
    keeps the one setting a judge reads from a list of key and value pairs, and none of the others, such
    as where a log is sent.
    """
    spec = {}
    for path in paths:
        node = spec
        parts = _SELECTION_SPLIT.split(path)
        for index, part in enumerate(parts):
            last = index == len(parts) - 1
            if "[" in part and "[]" not in part and not (last and _SELECTION.match(part)):
                raise ValueError("keep path " + path + " selects elements by a field on its last field only, as Name[Field=value]")
            if _SELECTION.match(part):
                name, field, value = _SELECTION.match(part).groups()
                node.setdefault(("select", name), []).append((field, value))
                continue
            if "{}" in part and not (last and part.endswith("{}") and "[]" not in part and part.count("{}") == 1):
                raise ValueError("keep path " + path + " takes the names of a map on its last field only")
            if "?" in part and not (last and part.endswith("?") and part.count("?") == 1 and "[]" not in part and "{}" not in part):
                raise ValueError("keep path " + path + " asks whether a field holds a value on its last field only")
            node = node.setdefault(part, True if last else {})
            if node is True and not last:
                raise ValueError("keep path " + path + " goes through a kept field")
    return _kept(data, spec)


# `Name[Field=value]`: the value is a plain word that may hold dots, so a path is split on the dots outside brackets.
_SELECTION = re.compile(r"^([A-Za-z][A-Za-z0-9]*)\[([A-Za-z][A-Za-z0-9]*)=([A-Za-z0-9_.:-]+)\]$")
_SELECTION_SPLIT = re.compile(r"\.(?![^\[]*\])")


def _plain(value):
    if isinstance(value, list):
        return all(_plain(item) for item in value)
    return value is None or isinstance(value, (str, int, float, bool))


def _kept(node, spec):
    if not isinstance(node, dict):
        return {}
    kept = {}
    for part, inner in spec.items():
        if isinstance(part, tuple):
            name = part[1]
            if isinstance(node.get(name), list):
                kept[name] = [
                    {key: value for key, value in item.items() if _plain(value)}
                    for item in node[name]
                    if isinstance(item, dict) and any(item.get(field) == wanted for field, wanted in inner)
                ]
            continue
        if part.endswith("?"):
            name = part[:-1]
            if node.get(name) not in (None, "", [], {}):
                kept[name] = True
            continue
        if part.endswith("{}"):
            name = part[:-2]
            if isinstance(node.get(name), dict):
                kept[name] = sorted(str(key) for key in node[name])
            continue
        name, each = (part[:-2], True) if part.endswith("[]") else (part, False)
        if name not in node:
            continue
        value = node[name]
        if each:
            if not isinstance(value, list):
                continue
            if inner is True:
                kept[name] = [item for item in value if _plain(item)]
            else:
                kept[name] = [_kept(item, inner) for item in value]
        elif inner is True:
            if _plain(value):
                kept[name] = value
        else:
            kept[name] = _kept(value, inner)
    return kept


def _ask(call, region, params, global_region, runner, sleep):
    """Run one command, and again while the catalog's `retry` says the answer is being prepared."""
    retry = call.get("retry", {"codes": [], "attempts": 1, "wait_seconds": 0})
    argv = _command(call, region, params, global_region)
    for attempt in range(retry["attempts"]):
        try:
            exit_code, stdout, stderr = runner(argv, PROCESS_TIMEOUT)
        except subprocess.TimeoutExpired:
            return _failed(call, region, params, "timeout", "no answer in time")
        except NotSaved:
            return dict(_base(call, region, params), status=WAITING, command=command_line(argv))
        except OSError as error:
            raise CollectError("aws_missing", str(error))
        if exit_code == 0:
            try:
                data = json.loads(stdout) if stdout.strip() else {}
            except ValueError:
                return _failed(call, region, params, "other", "the answer was not JSON")
            if isinstance(data, dict) and any(data.get(mark) for mark in PAGE_MARKS):
                return _failed(call, region, params, "other", CUT_LIST)  # before `keep`, which would drop the mark
            if "keep" in call:
                data = keep_only(data, call["keep"])
            answer = _base(call, region, params)
            answer.update(status="ok", data=data)
            return answer
        found = _ERROR_CODE.search(stderr)
        code = found.group(1) if found else None
        if code in call.get("absent_codes", []):
            answer = _base(call, region, params)
            answer.update(status="absent", code=code)
            return answer
        if code in retry["codes"] and attempt + 1 < retry["attempts"]:
            sleep(retry["wait_seconds"])
            continue
        return _failed(call, region, params, _classify(code, stderr), stderr or "exit code %d" % exit_code, code)
    raise AssertionError("a retry with no attempt")  # pragma: no cover


def _fill(params, account_id, item):
    """The call's params with {account_id}, {item} and {item.Field} filled in; None when a value is unsafe."""
    filled = {}
    for name, value in params.items():
        found = _PLACEHOLDER.match(value) if isinstance(value, str) else None
        if found:
            if found.group(1) == "account_id":
                value = account_id
            else:
                value = item.get(found.group(2)) if found.group(2) else item
                if not isinstance(value, str) or not _SAFE_VALUE.match(value):
                    return None, {name: value if isinstance(value, str) else None}
        filled[name] = value
    return filled, None


def _skipped(call, answers):
    """True when the catalog says not to ask: every listed setting of an earlier answer is on."""
    rule = call.get("skip_when_all_true")
    if not rule:
        return False
    source = answers.get(rule["call"], [])
    if len(source) != 1 or source[0]["status"] != "ok":
        return False
    settings = source[0]["data"].get(rule["path"], {})
    return all(settings.get(key) is True for key in rule["keys"])


def _another_account(call, answers, account_id):
    """True when the catalog says only one account can ask, and an earlier answer shows it is not this one.

    That answer names the account at `path`, or is `absent` when there is none (no organisation). When it
    failed or names no account, nothing is known and the call is asked."""
    rule = call.get("skip_unless_this_account")
    if not rule:
        return False
    source = answers.get(rule["call"], [])
    if len(source) != 1:
        return False
    if source[0]["status"] != "ok":
        return source[0]["status"] == "absent"
    value = source[0]["data"]
    for part in rule["path"].split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return isinstance(value, str) and value != account_id


def _waits(call, answers, probe):
    """True when an answer this call is planned from is not saved yet (the answers route only)."""
    sources = [call[rule]["call"] for rule in ("for_each", "skip_when_all_true", "skip_unless_this_account") if rule in call]
    if call["scope"] == "region" and "for_each" not in call:
        sources.append("account.regions")
        if probe is not None and call["id"] != probe["id"]:
            sources.append(probe["id"])
    return any(answer["status"] == WAITING for source in sources for answer in answers.get(source, []))


def _jobs(call, account_id, regions, regions_failure, answers, closed=()):
    """What to do for one call: a list of ready answers (failures) and (region, params) to ask.

    `closed`: the regions that refused the first regional read with the organisation-policy wording. A direct
    regional call is not asked there: its answer is stored as the same refusal, "not asked", in its place."""
    if _skipped(call, answers) or _another_account(call, answers, account_id):
        return []
    if "for_each" in call:
        jobs = []
        rule = call["for_each"]
        for source in answers.get(rule["call"], []):
            if source["status"] == "failed":
                message = "not asked: " + rule["call"] + " could not be read"
                jobs.append(_failed(call, source["region"], {}, source["reason"], message))
                continue
            if source["status"] != "ok":
                continue
            for item in source["data"].get(rule["path"], []):
                if "where" in rule and not common.where_matches(item, rule["where"]):
                    continue
                region = source["region"]
                if "region_field" in rule:
                    region = item.get(rule["region_field"]) if isinstance(item, dict) else None
                    if not isinstance(region, str) or not common.REGION.match(region):
                        jobs.append(_failed(call, None, {}, "other", "not asked: a region name is not in a known form"))
                        continue
                params, unsafe = _fill(call["params"], account_id, item)
                if params is None:
                    jobs.append(_failed(call, region, unsafe, "other", "not asked: a name is not in a form that can be used"))
                    continue
                jobs.append((region, params))
        return jobs
    params, _ = _fill(call["params"], account_id, None)
    if call["scope"] == "global":
        return [(None, params)]
    if regions_failure is not None:
        return [_failed(call, None, {}, regions_failure["reason"], "not asked: account.regions could not be read")]
    return [
        _failed(call, region, {}, "organisation_policy", "not asked: %s refused the first read there" % region)
        if region in closed
        else (region, dict(params))
        for region in regions
    ]


def collect_live(catalog, now, runner=run_aws, sleep=time.sleep):
    """Read the account: every call of the catalog, through the runner. Returns the evidence.

    Every command goes through ListedOnly first: one the catalog does not list stops the run
    (CollectError "call_not_listed") and the runner is never called for it.
    With the SavedAnswers runner, raises AnswersMissing while a call has no saved answer.
    """
    global_region = catalog["global_region"]
    runner = ListedOnly(catalog, runner)
    account_id, regions, regions_failure = None, [], None
    answers = {}
    ordered = []
    probe = probe_call(catalog)
    closed = set()  # enabled regions that refused the first regional read with the organisation-policy wording
    with concurrent.futures.ThreadPoolExecutor(max_workers=AT_ONCE) as pool:
        for call in planned_calls(catalog):
            if _waits(call, answers, probe):
                answers[call["id"]] = [{"status": WAITING}]
                continue
            jobs = _jobs(call, account_id, regions, regions_failure, answers, closed)
            futures = [
                job if isinstance(job, dict) else pool.submit(_ask, call, job[0], job[1], global_region, runner, sleep)
                for job in jobs
            ]
            results = [future if isinstance(future, dict) else future.result() for future in futures]
            answers[call["id"]] = results
            ordered.extend(results)
            if probe is not None and call["id"] == probe["id"]:
                closed = common.regions_closed_by_probe(results, regions)
            if call["id"] == "sts.caller_identity":
                identity = results[0]
                if identity["status"] == WAITING:
                    raise AnswersMissing([identity["command"]])
                account_id = identity["data"].get("Account") if identity["status"] == "ok" else None
                if not isinstance(account_id, str) or not common.ACCOUNT_ID.match(account_id):
                    raise CollectError("identity", identity.get("message", ""))
                runner.account_id = account_id
            if call["id"] == "account.regions":
                listing = results[0]
                if listing["status"] == "ok":
                    names = [region.get("RegionName") for region in listing["data"].get("Regions", [])]
                    regions = sorted(name for name in names if isinstance(name, str) and common.REGION.match(name))
                    runner.regions = list(regions)
                elif listing["status"] != WAITING:
                    regions_failure = listing
    missing = [answer["command"] for answer in ordered if answer["status"] == WAITING]
    if missing:
        raise AnswersMissing(list(dict.fromkeys(missing)))
    return {
        "format_version": FORMAT_VERSION,
        "account_id": account_id,
        "collected_at": common.format_time(now),
        "regions": regions,
        "answers": ordered,
    }


def load_evidence(path):
    """Replay: read an evidence file back. Starts no process. Refuses a file that is not evidence."""
    try:
        with open(path, encoding="utf-8") as handle:
            evidence = json.load(handle)
        if not isinstance(evidence, dict) or evidence["format_version"] != FORMAT_VERSION:
            raise ValueError("format version")
        if not common.ACCOUNT_ID.match(str(evidence["account_id"])):
            raise ValueError("account id")
        if not all(isinstance(region, str) and common.REGION.match(region) for region in evidence["regions"]):
            raise ValueError("regions")
        common.parse_time(evidence["collected_at"])
        for answer in evidence["answers"]:
            if not isinstance(answer["call"], str) or answer["status"] not in ("ok", "absent", "failed"):
                raise ValueError("answers")
            if not isinstance(answer.get("params", {}), dict):
                raise ValueError("answers")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise CollectError("evidence_unreadable", str(error))
    return evidence


# ---------------------------------------------------------------- answers saved by an assistant with an AWS MCP server


def command_line(argv):
    """The command as the assistant sends it: without the options that only set how the CLI prints and waits."""
    return shlex.join(argv[: -len(FIXED_OPTIONS)])


def _entries(saved, depth=0):
    """The entries of a saved reply, each with its `cli_command`, out of what the assistant's client put around them."""
    if depth > WRAPS_MAX:
        return []
    if isinstance(saved, str):
        try:
            return _entries(json.loads(saved), depth + 1)
        except ValueError:
            return []
    if isinstance(saved, list):
        return [entry for item in saved for entry in _entries(item, depth + 1)]
    if isinstance(saved, dict):
        if isinstance(saved.get("cli_command"), str):
            return [saved]
        for name in ("structuredContent", "result", "content", "text"):
            if saved.get(name):
                return _entries(saved[name], depth + 1)
    return []


def _as_cli(entry):
    """An entry of the server's reply as the CLI would have ended: (exit code, stdout, stderr).

    None when it is not in the form the server sends: nothing is guessed from it. An answer counts as one
    only with the status and the `ResponseMetadata` every AWS answer carries, so an object typed by hand,
    or cut on the way to the file, is never read as an empty account."""
    error, answer = entry.get("error"), entry.get("response")
    if isinstance(error, str) and error.strip():
        return 254, "", error
    if not isinstance(answer, dict):
        return None
    if isinstance(answer.get("response"), dict):
        entry, answer = answer, answer["response"]
    for name in ("validation_failures", "missing_context_failures", "failed_constraints"):
        if entry.get(name):
            return 254, "", name + ": " + json.dumps(entry[name])
    error, code = answer.get("error"), answer.get("error_code")
    if error or code:
        error = str(error or "")
        found = _ERROR_CODE.search(error)
        if code and not (found and found.group(1) == code):
            error = "An error occurred (%s): %s" % (code, error)
        return 254, "", error
    try:
        data = json.loads(answer.get("as_json") or answer.get("json") or "")
        fits = answer["status_code"] == 200 and isinstance(data.pop("ResponseMetadata"), dict)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    if not fits:
        return None
    cut = data.pop("pagination_token", None) or answer.get("pagination_token")
    if cut:
        data["NextToken"] = cut  # the mark `_ask` refuses a cut list by
    if data.get("ReportFormat") == _BYTES_REPORT and "," in str(data.get("Content")):  # base64 holds no comma
        data["Content"] = base64.b64encode(data["Content"].encode("utf-8")).decode("ascii")
    return 0, json.dumps(data), ""


def _cli_entries(saved):
    """[(the command's words, reply), ...] out of a saved reply of the open-source server, `reply` as in `_as_cli`."""
    entries = []
    for entry in _entries(saved):
        try:
            entries.append((tuple(shlex.split(entry["cli_command"])), _as_cli(entry)))
        except ValueError:
            continue
    return entries


class SavedAnswers:
    """The runner that reads saved replies instead of starting a process.

    A command is matched word for word, so an answer to another command, region or option answers nothing. A reply of
    the managed server is matched on the same words as boto3 takes them (sdk_call).
    An answer whose code the catalog's `retry` names (a report being prepared) stands for one attempt: the
    next attempt needs the next saved answer. With `finish`, what is missing is a failed read, never a wait."""

    def __init__(self, catalog, folder, finish=False, tool=CALL_AWS):
        self.finish = finish
        names = sdk_names(catalog)
        self._key = (lambda words: _sdk_key(*sdk_call(words, names))) if tool == RUN_SCRIPT else tuple
        read = _script_entries if tool == RUN_SCRIPT else _cli_entries
        self.unreadable = []  # names of files that hold no entry of the server's reply
        self._saved, self._bad, self._asked = {}, set(), {}
        self._codes = {(call["service"], call["operation"]): call["retry"]["codes"] for call in planned_calls(catalog) if "retry" in call}
        for path in sorted(folder.iterdir()):
            if path.name == STARTED or not path.is_file():
                continue
            entries = read(path.read_text(encoding="utf-8", errors="replace"))
            if not entries and path.suffix == ".json":
                self.unreadable.append(path.name)
            for key, reply in entries:
                if reply is None:
                    self._bad.add(key)
                else:
                    self._saved.setdefault(key, []).append(reply)

    @staticmethod
    def _code(reply):
        found = _ERROR_CODE.search(reply[2])
        return found.group(1) if found else None

    def _attempts(self, key, again):
        """The saved replies that stand for an attempt: each one that says "ask again", and the first that does not."""
        attempts = []
        for reply in self._saved.get(key, []):
            attempts.append(reply)
            if self._code(reply) not in again:
                break
        return attempts

    def __call__(self, argv, timeout):
        words = tuple(argv[: -len(FIXED_OPTIONS)])
        key, again = self._key(words), self._codes.get(words[1:3], [])
        replies = self._attempts(key, again)
        asked = self._asked[key] = self._asked.get(key, 0) + 1
        if asked <= len(replies):
            return replies[asked - 1]
        if replies and self._code(replies[-1]) not in again:
            return replies[-1]  # two calls of the catalog are the same command: one answer serves both
        if not self.finish:
            raise NotSaved
        return replies[-1] if replies else (254, "", BAD_ANSWER if key in self._bad else NO_ANSWER)


# ---- the server AWS manages: it takes a Python program that calls boto3, not an AWS CLI command

# How the catalog's AWS CLI words are written for boto3, where the usual rule (service as is, option in PascalCase,
# one text) does not hold. A call whose options boto3 names otherwise says so itself, in its `sdk_names`.
_SDK_SERVICES = {"s3api": "s3", "configservice": "config"}
_SDK_LISTS = ("attribute-names", "executable-users", "owner-ids", "owners", "restorable-by-user-ids")
_SDK_NUMBERS = ("max-items", "max-results")
_SDK_FILTER = re.compile(r"^Name=([^,=]+),Values=([^,=]+)$")

# The program. It returns each answer beside the call it was asked with, as one text with its digest: the server
# rounds long numbers and breaks on some characters outside ASCII, and a client can cut or mistype what it saves.
_PROGRAM = """import base64, boto3, hashlib, json
from concurrent.futures import ThreadPoolExecutor

READS = [
%s
]

def read(job):
    service, name, method, params, region = job
    try:
        client = boto3.client(service, region_name=region)
        if client.can_paginate(name) and "MaxResults" not in params:
            answer = client.get_paginator(name).paginate(**params).build_full_result()
            return [service, name, params, region, "pages", answer]
        return [service, name, params, region, "answer", method(client)(**params)]
    except Exception as error:
        return [service, name, params, region, "error", str(error)]

def plain(value):
    return base64.b64encode(value).decode() if isinstance(value, bytes) else value.isoformat()

jobs = [(s, n, m, p, region) for s, n, m, p, regions in READS for region in regions]
with ThreadPoolExecutor(max_workers=10) as pool:
    done = list(pool.map(read, jobs))
texts, size = [], 0
for entry in done:
    text = json.dumps(entry, default=plain)
    if len(text) > %d:
        text = json.dumps(entry[:4] + ["error", "the answer is too large for the server to send back"])
    size += len(text)
    if size > %d:
        break
    texts.append(text)
answers = "[" + ", ".join(texts) + "]"
result = {"answers": answers, "sha256": hashlib.sha256(answers.encode()).hexdigest()}
result
"""


def sdk_names(catalog):
    """(service, operation) -> the options boto3 names in another way than PascalCase, with that name."""
    return {(call["service"], call["operation"]): call["sdk_names"] for call in planned_calls(catalog) if "sdk_names" in call}


def sdk_call(words, names):
    """An AWS CLI command of the catalog, as boto3 takes it: (service, method, params, region). `names`: sdk_names(catalog)."""
    service, operation, region = words[1], words[2], words[-1]
    options = []
    for word in words[3:-2]:  # the command ends on --region and its value
        if word.startswith("--"):
            options.append((word[2:], []))
        else:
            options[-1][1].append(word)
    params = {}
    for option, values in options:
        name = names.get((service, operation), {}).get(option) or "".join(part.capitalize() for part in option.split("-"))
        found = _SDK_FILTER.match(values[0]) if option == "filters" else None
        if not values:
            value = True
        elif found:
            value = [{"Name": found.group(1), "Values": [found.group(2)]}]
        elif option in _SDK_NUMBERS:
            value = int(values[0])
        elif option in _SDK_LISTS or len(values) > 1:
            value = values
        else:
            value = json.loads(values[0]) if values[0].startswith("{") else values[0]
        params[name] = value
    return _SDK_SERVICES.get(service, service), operation.replace("-", "_"), params, region


def sdk_program(commands, names):
    """The program that makes these calls and no other. A value from the account is in it as a quoted text only."""
    rows = []  # one line for each read, with the regions it is asked in
    for command in commands:
        service, name, params, region = sdk_call(shlex.split(command), names)
        if rows and rows[-1][0] == (service, name, params):
            rows[-1][1].append(region)
        else:
            rows.append(((service, name, params), [region]))
    lines = ["    (%r, %r, lambda c: c.%s, %r, %r)," % (s, name, name, params, regions) for (s, name, params), regions in rows]
    return _PROGRAM % ("\n".join(lines), SCRIPT_REPLY_MAX, SCRIPT_REPLY_MAX)


def _script_replies(saved, depth=0):
    """The replies of the managed server in a saved file, out of what the assistant's client put around them."""
    if depth > WRAPS_MAX:
        return []
    if isinstance(saved, str):
        try:
            return _script_replies(json.loads(saved), depth + 1)
        except ValueError:
            return []
    if isinstance(saved, list):
        return [reply for item in saved for reply in _script_replies(item, depth + 1)]
    if isinstance(saved, dict):
        if "return_value" in saved:
            return [saved]
        for name in ("structuredContent", "result", "content", "text"):
            if saved.get(name):
                return _script_replies(saved[name], depth + 1)
    return []


def _script_entries(saved):
    """[(call, reply), ...] out of a saved reply of the managed server, `reply` as in `_as_cli`.

    Nothing is taken from a reply whose text is not the one the program put its digest on. An answer counts only
    with AWS's own status, or, for a list put together from its pages, which carries none, when the server's record of
    the calls it made (`api_calls`) says that read succeeded, as often as the reply holds an answer to it."""
    entries = []
    for reply in _script_replies(saved):
        try:
            value = reply["return_value"]
            if hashlib.sha256(value["answers"].encode("utf-8")).hexdigest() != value["sha256"] or reply["status"] != "success":
                continue
            made = [_same_name(call["operation"]) for call in reply["api_calls"] if call["status"] == "success"]
            for service, name, params, region, kind, answer in json.loads(value["answers"]):
                entries.append((_sdk_key(service, name, params, region), _script_reply(name, kind, answer, made)))
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return entries


def _same_name(operation):
    return operation.replace("_", "").lower()  # describe_db_instances and DescribeDBInstances


def _sdk_key(service, name, params, region):
    return service, name, json.dumps(params, sort_keys=True), region


def _script_reply(name, kind, answer, made):
    if kind == "error" and isinstance(answer, str) and answer.strip():
        return 254, "", answer
    if kind not in ("answer", "pages") or not isinstance(answer, dict) or _same_name(name) not in made:
        return None
    made.remove(_same_name(name))
    if kind == "answer":
        metadata = answer.pop("ResponseMetadata", None)
        if not isinstance(metadata, dict) or metadata.get("HTTPStatusCode") != 200:
            return None
    return 0, json.dumps(answer), ""


def start_answers(folder, now, tool=CALL_AWS):
    """An empty folder for the replies of one run, dated, with the tool the calls are made with. CollectError when the folder is not one this script made."""
    if folder.exists():
        if any(folder.iterdir()) and not (folder / STARTED).is_file():
            raise CollectError("answers_folder", str(folder))
        drop_answers(folder)
    folder.mkdir(parents=True)
    (folder / STARTED).write_text(common.dump_json({"started_at": common.format_time(now), "tool": tool}), encoding="utf-8")


def answers_started(folder, now):
    """When the run in the folder began, and the tool it uses. CollectError when none did, or too long ago to be the account of today."""
    try:
        begun = json.loads((folder / STARTED).read_text(encoding="utf-8"))
        started, tool = common.parse_time(begun["started_at"]), begun["tool"]
    except (OSError, ValueError, KeyError, TypeError):
        raise CollectError("answers_not_started", str(folder))
    if not 0 <= (now - started).total_seconds() <= ANSWERS_HOURS * 3600:
        raise CollectError("answers_not_started", str(folder))
    return started, tool


def drop_answers(folder):
    """Delete the saved replies: they hold every field AWS sent, also those `keep` leaves out of the evidence."""
    shutil.rmtree(folder)


def answer_batches(folder, commands, tool=CALL_AWS):
    """The next lists of commands to send, each with the file its reply goes in: [(path, [command, ...]), ...]."""
    most, shown = (SCRIPT_MAX, SCRIPTS_SHOWN) if tool == RUN_SCRIPT else (BATCH_MAX, BATCHES_SHOWN)
    taken = [int(path.stem[6:]) for path in folder.glob("batch-*.json") if path.stem[6:].isdigit()]
    first = max(taken, default=0) + 1
    lists = [commands[at : at + most] for at in range(0, len(commands), most)][:shown]
    return [(folder / ("batch-%03d.json" % (first + index)), batch) for index, batch in enumerate(lists)]

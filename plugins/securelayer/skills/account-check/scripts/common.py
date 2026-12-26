"""Small shared helpers: canonical JSON, UTC times, and the filter for text that comes from the account.

Standard library only. Nothing here talks to the network or starts a process.
"""

import datetime
import json
import re

STATUSES = ("ok", "to_fix", "not_checked", "not_applicable")
# Why a row is `not_checked`. The first seven are reads that failed ("read_only_role": refused, and the action is
# one SecurityAudit does not grant, named in the check's `needs`, so the read-only role can never read it;
# "organisation_policy": a policy of the account's organisation denied a call the role holds the permission for;
# "other_account": the read was refused on a resource that is not in this account, the bucket of an organisation
# trail kept in the organisation's log account, which no permission of this role can open).
# The last six are a judge that had every answer and still could not decide: ("rds_custom_oracle_ends") AWS ends
# RDS Custom for Oracle as a service on a known day, whatever the version, so no table date vouches for it;
# the dated table of a check does not hold what was found, or is too old to vouch for it; or ("administrator") the
# rule the row looks for is in the account's GuardDuty administrator account, which the check does not see; or
# ("no_detector") GuardDuty answered with no open finding where it is on, and the regions the row names have no
# detector to read; or ("budget_scope") the alerting budget is on a custom billing view, filters on record types
# or is on a metric that is not a billed cost, and the check keeps neither what a view holds nor a filter's values. A row prints its first reason only: failed reads come first, then a reason with a deadline
# before a plain table gap (the end of RDS Custom for Oracle must not hide behind another engine's not_in_table).
REASONS = (
    "no_permission",
    "read_only_role",
    "organisation_policy",
    "other_account",
    "service_off",
    "timeout",
    "other",
    "rds_custom_oracle_ends",
    "not_in_table",
    "table_too_old",
    "administrator",
    "no_detector",
    "budget_scope",
)

ACCOUNT_ID = re.compile(r"^[0-9]{12}$")
REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$")

# What a name from the account is reduced to before it reaches the result file and the
# report: these characters only, and a capped length. Anything else becomes "_".
_UNSAFE = re.compile(r"[^A-Za-z0-9._:/@+=-]")
IDENTIFIER_MAX = 80
IDENTIFIERS_MAX = 50


def planned_calls(catalog):
    """Every call of the catalog once, in the catalog's order: the setup, then each check's."""
    seen, calls = set(), []
    for call in list(catalog["setup"]) + [call for check in catalog["checks"] for call in check["calls"]]:
        if call["id"] not in seen:
            seen.add(call["id"])
            calls.append(call)
    return calls


def probe_call(catalog):
    """The first regional read: the first call of the catalog that is made once in each enabled region.

    It is asked in every enabled region before anything else regional. A region that refuses it with the
    organisation-policy wording is closed for the rest of the run (`closed` in `collect.collect_live`) and for
    the judge (`judge.closed_regions`), by the same rule (`regions_closed_by_probe`): a policy that
    closes a region refuses every read there, so one refusal stands for the region. Found by rule (scope
    "region", no `for_each`, no `skip_when_all_true`), never by name. One call is not a proof for a policy that
    denies one service only: the other services' reads in that region are then stored as refused without being
    asked, the judge leaves the region out and the report names it as not read (judge.closed_regions), never as
    fine, but the answers the policy allows there are lost. The same holds for the services a region deny exempts
    (AWS Control Tower's: Access Analyzer, IAM Identity Center among them): they are not asked in a closed region."""
    return next(
        (
            call
            for call in planned_calls(catalog)
            if call["scope"] == "region" and "for_each" not in call and "skip_when_all_true" not in call
        ),
        None,
    )


def refused_by_organisation(answer):
    """A read a policy of the account's organisation refused (the collector's `organisation_policy` reason)."""
    return answer.get("status") == "failed" and answer.get("reason") == "organisation_policy"


def regions_closed_by_probe(probe_answers, regions):
    """The enabled regions whose answer to the probe (`probe_call`) was refused by the organisation.

    The one definition of a closed region for a run being collected and for evidence being judged, so a run
    read today and a file saved before the rule give the same regions."""
    return {answer.get("region") for answer in probe_answers if refused_by_organisation(answer) and answer.get("region") in regions}


def dump_json(value):
    """The one way a file is written: sorted keys, two spaces, a trailing newline."""
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def parse_time(text):
    """An aware UTC datetime from an ISO 8601 text ("...Z" or with an offset)."""
    text = str(text).strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    moment = datetime.datetime.fromisoformat(text)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.astimezone(datetime.timezone.utc)


def format_time(moment):
    """2026-11-23T22:15:00Z, to the second."""
    return moment.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitise(text):
    """A name from the account, reduced to the safe character set and the capped length."""
    clean = _UNSAFE.sub("_", str(text))
    if len(clean) > IDENTIFIER_MAX:
        clean = clean[: IDENTIFIER_MAX - 3] + "..."
    return clean


def sanitise_all(names):
    """Sorted, de-duplicated, sanitised names, and how many were left out by the cap."""
    clean = sorted({sanitise(name) for name in names})
    return clean[:IDENTIFIERS_MAX], max(0, len(clean) - IDENTIFIERS_MAX)


def _filled(value):
    """A value as text: a list reads as its items with commas (the ports of a check, say)."""
    return ", ".join(str(item) for item in value) if isinstance(value, list) else str(value)


def where_matches(item, where):
    """True when an item of a listing passes a catalog `where` filter.

    The filter names a field that holds a JSON object as text (the pattern of a rule, say),
    a key of that object, and the one value the key must hold or list:
    {"field": "Pattern", "json_key": "source", "has": "aws.service"}. Text that is not a
    JSON object, a missing key, or a value in another shape is no match.
    """
    if not isinstance(item, dict) or not isinstance(item.get(where["field"]), str):
        return False
    try:
        pattern = json.loads(item[where["field"]])
    except ValueError:
        return False
    if not isinstance(pattern, dict):
        return False
    value = pattern.get(where["json_key"])
    if isinstance(value, str):
        return value == where["has"]
    return isinstance(value, list) and where["has"] in value


def fill(text, values):
    """Replace {name} by values[name]; a name that is not in values is left as written."""
    return re.sub(r"\{([a-z_]+)\}", lambda m: _filled(values.get(m.group(1), m.group(0))), text)


# ---------------------------------------------------------------- the copy to share

SHARE_CODE = re.compile(r"^R-([0-9]{3,})$")


def share_codes_valid(codes):
    """True for a map of name to code in the shape the key file holds: one code per name, never twice."""
    return (
        isinstance(codes, dict)
        and all(isinstance(name, str) and isinstance(code, str) and SHARE_CODE.match(code) for name, code in codes.items())
        and len(set(codes.values())) == len(codes)
    )


def share_names(result, fixed):
    """Every name of the result that must not leave the machine: the account id and the identifiers."""
    names = {result["account_id"]}
    for row in result["rows"]:
        names.update(name for name in row["identifiers"] if name not in fixed)
    return names


def add_share_codes(codes, names):
    """The map with a code for each name. A code already given stays; a new name takes the next number."""
    grown = dict(codes)
    highest = max([int(SHARE_CODE.match(code).group(1)) for code in grown.values()] or [0])
    for name in sorted(set(names) - set(grown)):
        highest += 1
        grown[name] = "R-%03d" % highest
    return grown


def share_copy(result, codes, fixed):
    """A copy of the result where each name from the account is its code. The renderer only ever sees this copy."""
    copy = json.loads(json.dumps(result))
    copy["account_id"] = codes[result["account_id"]]
    for row in copy["rows"]:
        row["identifiers"] = [name if name in fixed else codes[name] for name in row["identifiers"]]
    return copy

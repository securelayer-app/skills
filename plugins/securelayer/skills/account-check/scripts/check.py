"""The one entry point: collect (or replay), judge, render, and write the files.

    python3 check.py                       read the account the AWS CLI is signed in to
    python3 check.py --replay FILE         judge and print recorded answers; no AWS access
    python3 check.py --answers start       no AWS CLI: print the calls for an assistant to make through its AWS
                                           MCP server, and the file to save each reply in
    python3 check.py --answers start --tool run_script
                                           the same for the server AWS manages: print programs for its run_script tool
    python3 check.py --answers next        read the saved replies: print the calls left, or judge and print
    python3 check.py --answers finish      judge with what is saved; a call with no answer is a failed read
    options: --out FOLDER (default ./securelayer-check), --now 2026-11-23T22:15:00Z,
             --share (also write a copy of the report to forward, names replaced by short codes),
             --all (every check of the catalog; without it, the checks the catalog marks public)

Files, all under <out>/<account id>/ (times are UTC):
    evidence-<date>.json                 the raw answers, named after the day the account was read
    result-<date>-<time>.json            the record; the file the next run compares with
    report-<date>.<fr|en>.md and .html   the same report, in French and in English
    with --share, also:
    report-<date>-to-share.<fr|en>.html  the copy to forward: every name from the account is a code
    share-codes.json                     the key, name to code, the same code every run. It holds the
                                         names: it stays on the reader's machine

A result is never overwritten: a second run in the same second gets "-2" before ".json".
The replies of --answers are saved in <out>/answers/, a folder the script makes, and deletes as soon as the
evidence is written, or when they are too old to judge.
The reports and the evidence of a day are replaced by a later run of that day, and the
line printed for them then starts with "replaced".
"""

import argparse
import datetime
import json
import pathlib
import re
import sys
import time

sys.dont_write_bytecode = True  # leave nothing in the folder the scripts are run from

import collect  # noqa: E402
import common  # noqa: E402
import judge  # noqa: E402
import page  # noqa: E402
import render  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_OUT = "securelayer-check"
ANSWERS = "answers"  # under the --out folder: the replies saved on the --answers route

def _as_is(result):
    return result


# Result format to the function that turns a result of that format into the current shape.
# A format that is not here is not compared; the report says so.
READERS = {1: _as_is}
_RESULT_NAME = re.compile(r"^result-([0-9]{4}-[0-9]{2}-[0-9]{2})-([0-9]{6})(?:-([0-9]+))?\.json$")


def _moment(text):
    try:
        return common.parse_time(text)
    except ValueError:
        raise argparse.ArgumentTypeError("not a date and time such as 2026-11-23T22:15:00Z: " + text)


def _arguments(argv):
    parser = argparse.ArgumentParser(prog="check.py", description="Read-only check of one AWS account.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--replay", metavar="FILE", help="judge recorded answers instead of reading the account")
    source.add_argument(
        "--answers", choices=("start", "next", "finish"), help="read the account through an assistant's AWS MCP server"
    )
    parser.add_argument(
        "--tool", choices=(collect.CALL_AWS, collect.RUN_SCRIPT), help="with --answers start: the MCP server's tool that makes the calls"
    )
    parser.add_argument("--out", metavar="FOLDER", default=DEFAULT_OUT, help="where the files go")
    parser.add_argument("--now", metavar="TIME", type=_moment, help="the run's date and time, in UTC")
    parser.add_argument("--share", action="store_true", help="also write a copy of the report with names replaced by codes")
    parser.add_argument("--all", action="store_true", help="run every check of the catalog, not only the public ones")
    args = parser.parse_args(argv)
    if args.tool and not args.answers:
        parser.error("--tool goes with --answers")
    return args


def _read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def selected(catalog, every=False):
    """The catalog a run reads and judges with: its public checks, or every check with --all.

    The cut is made here, before the collector plans a call: a check that is not selected has no
    call in the plan, so none is made, and the gate refuses its command like any other the plan does
    not list. The renderer still gets the whole catalog, to count what the run left out."""
    if every:
        return catalog
    return dict(catalog, checks=[check for check in catalog["checks"] if check["visibility"] == "public"])


def previous_result(folder, key, account_id, readers=READERS):
    """The newest earlier result of this account in the folder, in any format, or None.

    A result in a format `readers` knows comes back in the current shape. One in another format
    comes back as {render.UNREADABLE: {...}}: the report names it and compares nothing. A file that is
    not JSON, not a result, or of another account is skipped without a word."""
    earlier = []
    for path in folder.glob("result-*.json"):
        found = _RESULT_NAME.match(path.name)
        if found and (found.group(1), found.group(2), int(found.group(3) or 1)) < key:
            earlier.append(((found.group(1), found.group(2), int(found.group(3) or 1)), path))
    for _, path in sorted(earlier, reverse=True):
        try:
            found = _read_json(path)
            moment = common.parse_time(found["collected_at"])
            version = found["format_version"]
            if isinstance(version, bool) or not isinstance(version, int) or found["account_id"] != account_id or "rows" not in found:
                continue
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
        reader = readers.get(version)
        if reader is None:
            return {render.UNREADABLE: {"collected_at": common.format_time(moment), "format_version": version}}
        try:
            previous = reader(found)
            common.parse_time(previous["collected_at"])
            if all(isinstance(row["id"], str) and row["status"] in common.STATUSES for row in previous["rows"]):
                return previous
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return None


def _write_new(folder, date, clock, text):
    """Write the result under a name no earlier run holds. Returns the path and its place in the order."""
    number = 1
    while True:
        name = "result-%s-%s%s.json" % (date, clock, "" if number == 1 else "-%d" % number)
        try:
            with open(folder / name, "x", encoding="utf-8") as handle:
                handle.write(text)
            return folder / name
        except FileExistsError:
            number += 1


def _next_key(folder, date, clock):
    number = 1
    while (folder / ("result-%s-%s%s.json" % (date, clock, "" if number == 1 else "-%d" % number))).exists():
        number += 1
    return (date, clock, number)


def _write(path, text):
    """Write a file of the day. Says whether an earlier one was there with other content."""
    word = "wrote"
    if path.exists():
        if path.read_text(encoding="utf-8") == text:
            return "kept"
        word = "replaced"
    path.write_text(text, encoding="utf-8")
    return word


def _share_codes(path):
    """The key file's map, {} when there is none yet. ValueError when it is there and not a map of codes."""
    if not path.exists():
        return {}
    try:
        codes = _read_json(path)
    except (OSError, ValueError):
        raise ValueError("the share codes file cannot be read")
    if not common.share_codes_valid(codes):
        raise ValueError("the share codes file is not a map of names to codes")
    return codes


def main(argv=None, runner=collect.run_aws, sleep=time.sleep, out=None, err=None, catalog=None, readers=READERS):
    """`catalog` and `readers` are for tests: the catalog to judge with, and the result formats to read."""
    out = out or sys.stdout
    err = err or sys.stderr
    args = _arguments(argv)
    catalog = catalog or _read_json(ROOT / "references" / "catalog.json")
    strings = _read_json(ROOT / "references" / "strings.json")
    css = page.style_sheet(*((ROOT / "assets" / name).read_text(encoding="utf-8") for name in ("fonts.css", "report.css")))
    now = args.now or datetime.datetime.now(datetime.timezone.utc)
    covered = selected(catalog, args.all)
    answers = pathlib.Path(args.out) / ANSWERS

    try:
        if args.answers:
            evidence = _from_answers(covered, args.answers, args.tool, answers, now, out)
            if evidence is None:
                return 0
        elif args.replay:
            evidence = collect.load_evidence(args.replay)
        else:
            evidence = collect.collect_live(covered, now, runner=runner, sleep=sleep)
    except collect.CollectError as error:
        for language in render.LANGUAGES:
            print(strings["cli"][error.kind][language], file=err)
        return 2

    result = judge.judge_evidence(covered, evidence, now, render.LAYOUT_VERSION)
    folder = pathlib.Path(args.out) / result["account_id"]
    folder.mkdir(parents=True, exist_ok=True)
    stamp = common.format_time(now)
    date, clock = stamp[:10], stamp[11:19].replace(":", "")

    previous = previous_result(folder, _next_key(folder, date, clock), result["account_id"], readers)
    reports = render.render(result, previous, catalog, strings, css)

    evidence_path = folder / render.evidence_file_name(evidence["collected_at"])
    print(_write(evidence_path, common.dump_json(evidence)), evidence_path, file=out)
    if args.answers:
        collect.drop_answers(answers)
        print("deleted", answers, file=out)
    print("wrote", _write_new(folder, date, clock, common.dump_json(result)), file=out)
    for (language, kind), text in sorted(reports.items()):
        path = folder / ("report-%s.%s.%s" % (date, language, kind))
        print(_write(path, text), path, file=out)
    if args.share:
        return _write_share(folder, result, previous, catalog, strings, css, date, out, err)
    return 0


def _from_answers(catalog, word, tool, folder, now, out):
    """One step of the --answers route: the evidence, or None once the calls left to make are printed.

    `tool` counts at the start only: the folder remembers it for the steps after."""
    if word == "start":
        collect.start_answers(folder, now, tool or collect.CALL_AWS)
    try:
        started, tool = collect.answers_started(folder, now)
    except collect.CollectError:
        if (folder / collect.STARTED).is_file():  # the script's own folder: its replies can no longer be judged
            collect.drop_answers(folder)
            print("deleted", folder, file=out)
        raise
    saved = collect.SavedAnswers(catalog, folder, finish=word == "finish", tool=tool)
    for name in saved.unreadable:
        print("could not be read as the server's reply: " + name, file=out)
    try:
        return collect.collect_live(catalog, started, runner=saved, sleep=lambda seconds: None)
    except collect.AnswersMissing as missing:
        batches = collect.answer_batches(folder, missing.commands, tool)
        shown = sum(len(commands) for _, commands in batches)
        print("calls to make now: %d. More can follow once these are saved." % shown, file=out)
        for path, commands in batches:
            if tool == collect.RUN_SCRIPT:
                print("save as: %s\n--- program\n%s--- end" % (path, collect.sdk_program(commands, collect.sdk_names(catalog))), file=out)
            else:
                print("save as: %s\n%s" % (path, json.dumps(commands)), file=out)
        return None
    except collect.CollectError as error:
        collect.drop_answers(folder)
        raise collect.CollectError("answers_identity" if error.kind == "identity" else error.kind, error.detail)


def _write_share(folder, result, previous, catalog, strings, css, date, out, err):
    """The key file and the copy to share, built from a copy of the result that holds codes, never names."""
    keys_path = folder / render.SHARE_KEYS_FILE
    try:
        codes = _share_codes(keys_path)
    except ValueError:
        for language in render.LANGUAGES:
            print(strings["cli"]["share_codes_unreadable"][language], file=err)
        return 2
    fixed = judge.fixed_markers(catalog) | render.region_settings(result, strings)
    codes = common.add_share_codes(codes, common.share_names(result, fixed))
    pages = render.render_share(common.share_copy(result, codes, fixed), previous, catalog, strings, css)
    print(_write(keys_path, common.dump_json(codes)), keys_path, file=out)
    for language, text in sorted(pages.items()):
        path = folder / ("report-%s-to-share.%s.html" % (date, language))
        print(_write(path, text), path, file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

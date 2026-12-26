"""The renderer: a result (and the previous one of the same account) in, the report out.

Pure code: no network, no process, no clock. The report opens on the result, then gives what needs a fix first,
what comes after that, what is fine, what could not be read, the questions only a person can answer, what a review
adds, and a few lines about the report itself. A block with nothing to say is left out. It is built once as a
list of plain blocks and written twice from it: as Markdown here, and as one self-contained HTML file by page.py
(the style sheet and its typefaces are inlined, nothing is fetched). Every word comes from references/strings.json and the catalog; every
count is computed here from the result. Names that come from the account are filtered again before
printing and escaped in the HTML.

LAYOUT_VERSION changes when a block is added, removed or moved.
"""

import re

import common
import page

LAYOUT_VERSION = 2
UNREADABLE = "unreadable"  # the key of a "previous" that stands for a result this version cannot read
SHARE_KEYS_FILE = "share-codes.json"
SHARE_OPTION = "--share"
LANGUAGES = ("fr", "en")
MAX_FIX_NEXT = 5
MAX_PROMPTS_PER_AREA = 3
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]+$")
_AWS_ID = re.compile(r"^([a-z]+)-[0-9a-z]{8,}$")
_KEY = re.compile(r"^key-([0-9])$")
_FINDING = re.compile(r"^[0-9a-f]{32}$")  # a GuardDuty finding
# The reasons where the name of the read helps: the reader can grant it, or see which one failed.
_NAMES_THE_READ = ("no_permission", "timeout", "other")


def text(value):
    return ("text", str(value))


def code(value):
    """A name or an id, printed as code. Filtered here whatever the caller gave."""
    return ("code", common.sanitise(value))


def strong(value):
    return ("strong", str(value))


def joined(parts, last=", "):
    """The parts with a comma between them, and `last` before the last one."""
    out = []
    for index, part in enumerate(parts):
        out.extend(([text(last if index == len(parts) - 1 else ", ")] if index else []) + [part])
    return out


def compare(result, previous):
    """What changed since the previous result, on the ids both share. None on a first run."""
    if previous is None:
        return None
    before = {row["id"]: row["status"] for row in previous["rows"]}
    changes = {"fixed": [], "new": [], "open": [], "added": []}
    for row in result["rows"]:
        if row["id"] not in before:
            changes["added"].append(row["id"])
        elif before[row["id"]] == "to_fix" and row["status"] in ("ok", "not_applicable"):
            changes["fixed"].append(row["id"])
        elif before[row["id"]] == "to_fix" and row["status"] in ("to_fix", "not_checked"):
            changes["open"].append(row["id"])
        elif row["status"] == "to_fix":
            changes["new"].append(row["id"])
    return changes


def evidence_file_name(collected_at):
    return "evidence-" + common.format_time(common.parse_time(collected_at))[:10] + ".json"


class Words:
    """The fixed words of one language, with the status words filled into the sentences that use them."""

    def __init__(self, strings, language):
        self.language = language
        self.status = {key: words[language] for key, words in strings["status"].items()}
        self.reason = {key: words[language] for key, words in strings["reason"].items()}
        self.product = strings["product"]["name"][language]
        self.colon = strings["report"]["colon"][language]
        self.months = strings["months"][language]
        self.sources = strings["sources"]
        self.places = strings["places"]
        self._report = strings["report"]
        self._fills = {key + "_word": word for key, word in self.status.items()}
        self.inline = {key: word[:1].lower() + word[1:] for key, word in self.status.items()}
        self._fills.update({key + "_inline": word for key, word in self.inline.items()})

    def __call__(self, key, **values):
        return common.fill(self._report[key][self.language], dict(self._fills, **values))

    def day(self, moment):
        """A date as people write it: 24 November 2026."""
        stamp = common.format_time(common.parse_time(moment))
        return "%d %s %s" % (int(stamp[8:10]), self.months[int(stamp[5:7]) - 1], stamp[:4])

    def moment(self, moment):
        return self("moment", date=self.day(moment), time=common.format_time(common.parse_time(moment))[11:16])

    def counted(self, key, count, **values):
        """The sentence for one, or the one for several."""
        return self(key + ("_one" if count == 1 else "_many"), n=count, **values)

    def place(self, *keys, **values):
        entry = self.places
        for key in keys:
            entry = entry[key]
        return common.fill(entry[self.language], values)


def based_on(check, words):
    """One sentence naming the bodies whose security guides the check is drawn from, each once.

    The exact references stay in the catalog (`drawn_from`). A source with no entry under `sources` is not named."""
    bodies = []
    for entry in check["drawn_from"]:
        body = words.sources.get(entry["source"], {}).get(words.language)
        if body and body not in bodies:
            bodies.append(body)
    if not bodies:
        return None
    return words("based_on", bodies="".join(part[1] for part in joined([text(body) for body in bodies], words("and"))))


def _regions(regions, words, key="region"):
    """"region a", or "regions a, b and c"."""
    names = "".join(part[1] for part in joined([text(common.sanitise(region)) for region in regions], words("and")))
    return words.place(key + ("_one" if len(regions) == 1 else "_many"), regions=names)


def region_settings(result, strings):
    """The identifiers that name only a region and one of its settings: no name from the account, so a copy to share keeps them."""
    named = {name for row in result["rows"] for name in row["identifiers"]}
    return {name for name in named if _REGION.match(name.split("/")[0]) and "/".join(name.split("/")[1:]) in strings["places"]["in_region"]}


def where(row, words):
    """The places a row names, in words a reader can follow in the AWS console, as parts.

    An identifier is what the judge wrote: "<region>/<marker>" for a setting of a region, "<kind>/<name>/<detail>" with
    or without its region for a resource, "<thing>:none" for something missing. What it does not know is printed
    as it is, as code."""
    known, order, groups = words.places, [], {}

    def group(key):
        if key not in groups:
            order.append(key)
            groups[key] = []
        return groups[key]

    for identifier in row["identifiers"]:
        if identifier in known["whole"]:
            group(("whole", identifier))
            continue
        rest = identifier.split("/")
        region = rest.pop(0) if len(rest) > 1 and _REGION.match(rest[0]) else None
        if region and len(rest) == 1 and rest[0] in known["in_region"]:
            group(("regions", words.place("in_region", rest[0]))).append(region)
            continue
        kind = rest.pop(0) if len(rest) > 1 and rest[0] in known["kinds"] else None
        detail = None
        if len(rest) > 1 and (rest[-1] in known["details"] or rest[-1].isdigit() or _KEY.match(rest[-1])):
            detail = rest.pop()
        details = group(("resource", kind, "/".join(rest), region))
        if detail:
            details.append(detail)

    items = []
    for key in order:
        found = groups[key]
        if key[0] == "whole":
            items.append([text(words.place("whole", key[1]))])
        elif key[0] == "regions":
            items.append([text(key[1] + " (" + _regions(found, words) + ")" if key[1] else _regions(found, words))])
        else:
            _, kind, name, region = key
            aws_id = _AWS_ID.match(name)
            label = ""
            if kind:
                label = words.place("kinds", kind)
            elif aws_id and aws_id.group(1) in known["prefixes"]:
                label = words.place("prefixes", aws_id.group(1))
            elif _FINDING.match(name):
                label = words.place("finding")
            ports = [detail for detail in found if detail.isdigit()]
            notes = []
            if ports:
                listed = "".join(part[1] for part in joined([text(port) for port in ports], words("and")))
                notes.append(words.place("port_one" if len(ports) == 1 else "port_many", ports=listed))
            for detail in found:
                key_number = _KEY.match(detail)
                if key_number:
                    notes.append(words.place("key", n=key_number.group(1)))
                elif detail in known["details"]:
                    notes.append(words.place("details", detail))
            notes += [region] if region else []
            items.append(([text(label + " ")] if label else []) + [code(name)] + ([text(" (" + ", ".join(notes) + ")")] if notes else []))
    parts = []
    for index, item in enumerate(items):
        parts += ([text(", ")] if index else []) + item
    if row["identifiers_more"]:
        parts.append(text(" " + words("more_places", n=row["identifiers_more"])))
    return parts


def _slots(sentence, **parts):
    """A sentence with `{name}` slots, as parts: each slot is printed as code."""
    out = []
    for piece in re.split(r"(\{[a-z]+\})", sentence):
        if piece:
            out.append(code(parts[piece[1:-1]]) if piece[1:-1] in parts else text(piece))
    return out


def build(result, previous, catalog, strings, language, share=False):
    """The report, as a list of (kind, ...) tuples that both writers read. A heading carries its key, and a paragraph
    of the opening its part, so that the page can place them.

    `share` is for the copy to share: the result it is given already holds codes in place of names,
    and two fixed sentences say so. Nothing else changes."""
    words = Words(strings, language)
    checks = {check["id"]: check for check in catalog["checks"]}
    rows = result["rows"]
    by_status = {status: [row for row in rows if row["status"] == status] for status in common.STATUSES}

    def filled(check_id, field):
        return common.fill(checks[check_id][field][language], checks[check_id]["params"])

    def fix(row):
        """Where, why and how, then what the check is based on."""
        facts = []
        if row["identifiers"]:
            facts.append((words("fix_where"), where(row, words)))
        facts.append((words("fix_why"), [text(filled(row["id"], "why"))]))
        facts.append((words("fix_how"), [text(filled(row["id"], "fix"))]))
        blocks = [("facts", facts, words.colon)]
        if row.get("list_built_at"):  # read from a list AWS builds at most every four hours
            blocks.append(("para", [text(words("list_built_note", time=words.moment(row["list_built_at"])))]))
        source = based_on(checks[row["id"]], words)
        return blocks + ([("note", [text(source)])] if source else [])

    # The same order for everyone: signs of an attack, what is open to everyone, who can get in, backups, alerts, then the rest.
    to_fix = sorted(by_status["to_fix"], key=lambda row: (checks[row["id"]]["fix_order"], row["id"]))
    first, rest = to_fix[:MAX_FIX_NEXT], to_fix[MAX_FIX_NEXT:]
    fine, unread = by_status["ok"], by_status["not_checked"]

    # The result, first
    doc = [("title", words.product), ("para", _slots(words("account_line", account="{account}", date=words.day(result["collected_at"])), account=result["account_id"]), "account")]
    nothing_read = bool(unread) and not to_fix and not fine
    if rest:
        lead = words("lead_many", n=len(to_fix), first=len(first))
    elif to_fix:
        lead = words("lead_one" if len(to_fix) == 1 else "lead_few", n=len(to_fix))
    else:
        lead = words("lead_unread" if nothing_read or not rows else "lead_none")
    doc.append(("lead", [text(lead)]))
    counted = (("ok", fine), ("unread", [] if nothing_read else unread), ("na", by_status["not_applicable"]))
    counts = [(key, words.counted(key, len(found))) for key, found in counted if found]
    if counts:
        doc.append(("counts", counts))
    if result.get("management_account") is True:  # one account per run
        doc.append(("para", [text(words("management_note"))]))
    if share:
        doc.append(("para", [text(words("share_note"))], "codes"))

    # Since the last report: nothing on a first run
    unreadable = previous.get(UNREADABLE) if previous else None
    changes = None if unreadable else compare(result, previous)
    if unreadable or changes is not None:
        doc.append(("heading", words("since_heading"), "since"))
    if unreadable:
        doc.append(("para", [text(words("since_unreadable", date=words.day(unreadable["collected_at"])))]))
    elif changes is not None:
        line = words("since_compared", date=words.day(previous["collected_at"]))
        if not (changes["fixed"] or changes["new"] or changes["added"]):
            line += " " + words("since_nothing")
        doc.append(("para", [text(line)]))
        status = {row["id"]: row["status"] for row in rows}
        for key in ("fixed", "new", "open", "added"):
            if changes[key]:
                items = []
                for check_id in changes[key]:
                    not_read = " (" + words("since_unread_now") + ")" if key == "open" and status[check_id] == "not_checked" else ""
                    items.append([text(filled(check_id, "title" if key == "fixed" or status[check_id] != "to_fix" and key == "added" else "problem") + not_read)])
                doc += [("subheading", words("since_" + key)), ("list", items)]

    # What needs a fix: the first ones in full, the others folded
    if first:
        doc.append(("heading", words("fix_heading"), "fix"))
    for row in first:
        doc += [("subheading", filled(row["id"], "problem"))] + fix(row)
    if rest:
        doc.append(("heading", words("rest_heading"), "rest"))
        doc.append(("para", [text(words.counted("rest", len(rest), first=len(first)))]))
        doc += [("folded", filled(row["id"], "problem"), fix(row)) for row in rest]

    if fine:
        doc += [("heading", words("ok_heading"), "ok"), ("list", [[text(filled(row["id"], "title"))] for row in fine])]

    if unread:
        doc.append(("heading", words("unread_heading"), "unread"))
        items = []
        for row in unread:
            # A reason can name a value of the check: filled from the catalog.
            reason = common.fill(words.reason.get(row["reason"], words.reason["other"]), checks[row["id"]]["params"])
            item = [strong(filled(row["id"], "title")), text(words.colon + reason + ".")]
            if row["identifiers"]:  # what could not be judged, when the judge named it
                item += [text(" " + words("fix_where") + words.colon), *where(row, words), text(".")]
            if row["unread"] and row["reason"] in _NAMES_THE_READ:
                item += [text(" " + words("unread_calls") + words.colon), *joined([code(action) for action in row["unread"]]), text(".")]
            if row["reason"] in ("read_only_role", "other_account"):  # where to look in the console instead
                item.append(text(" " + words("by_hand_instead") + " " + filled(row["id"], "by_hand")))
            items.append(item)
        doc.append(("list", items))

    # Go deeper yourself: three prompts at most per heading, then one question per regulated
    # field (`niche`), in a list of its own that the cap does not touch. None of them is counted. A
    # heading this run covered no check of asks nothing, as in a public build, which leaves it out.
    doc.append(("heading", words("deeper_heading"), "deeper"))
    doc.append(("para", [text(words("deeper_intro"))]))
    covered = {row["area"] for row in rows}
    for area in catalog["areas"]:
        if rows and area["code"] not in covered:
            continue
        prompts = sorted(
            (prompt for prompt in catalog["prompts"] if prompt.get("area") == area["code"]),
            key=lambda prompt: prompt["level"],
        )[:MAX_PROMPTS_PER_AREA]
        if prompts:
            doc.append(("subheading", area["title"][language]))
            doc.append(("list", [[text(prompt["text"][language])] for prompt in prompts]))
    by_field = [prompt for prompt in catalog["prompts"] if "niche" in prompt]
    if by_field:
        doc.append(("subheading", words("deeper_niche_heading")))
        doc.append(("list", [[text(prompt["text"][language])] for prompt in by_field]))

    # What a review adds, and who to ask
    doc.append(("heading", words("review_heading"), "review"))
    doc += [("para", [text(catalog["review"][key][language])]) for key in ("text", "contact", "signature")]

    # About this report
    doc.append(("heading", words("about_heading"), "about"))
    regions, closed = result["covered"]["regions"], result["covered"].get("regions_closed") or []
    day = words.day(result["collected_at"])
    line = words("about_read_in", date=day, regions=_regions(regions, words, "in_region")) if regions else words("about_read", date=day)
    if closed:  # a result written before this field existed has none
        line += " " + words.counted("about_closed", len(closed))
    doc.append(("para", [text(line)]))
    file = evidence_file_name(result["collected_at"])
    if share:
        doc.append(("para", _slots(words("about_share_files", file="{file}", keys="{keys}"), file=file, keys=SHARE_KEYS_FILE)))
    else:
        doc.append(("para", _slots(words("about_names", option="{option}") + " " + words("about_evidence", file="{file}"), option=SHARE_OPTION, file=file)))
    doc.append(("para", [text(words("about_again"))]))
    apart = by_status["not_applicable"]
    if apart:
        doc.append(("folded", words.counted("about_na", len(apart)), [("list", [[text(filled(row["id"], "title"))] for row in apart])]))
    return doc


# ---------------------------------------------------------------- Markdown


def _md_inline(parts, in_table=False):
    out = []
    for part in parts:
        if part[0] == "code":
            out.append("`" + part[1] + "`")
        else:
            value = part[2] if part[0] == "status" else part[1]
            value = value.replace("<", "&lt;").replace(">", "&gt;")
            if part[0] == "strong":
                value = "**" + value + "**"
            out.append(value.replace("|", "\\|") if in_table else value)
    return "".join(out)


def to_markdown(doc):
    lines = []
    for block in doc:
        kind = block[0]
        if kind == "title":
            lines += ["# " + block[1], ""]
        elif kind == "heading":
            lines += ["## " + block[1], ""]
        elif kind == "subheading":
            lines += ["### " + block[1], ""]
        elif kind == "subheading_parts":
            lines += ["### " + _md_inline(block[1]), ""]
        elif kind in ("para", "note"):
            lines += [_md_inline(block[1]), ""]
        elif kind == "counts":
            lines += [" ".join(sentence for _, sentence in block[1]), ""]
        elif kind == "lead":
            lines += ["**" + _md_inline(block[1]) + "**", ""]
        elif kind == "folded":  # a terminal folds nothing: a heading and what is under it
            lines += ["### " + block[1], "", to_markdown(block[2])]
        elif kind == "facts":
            lines += ["- " + label + block[2] + _md_inline(value) for label, value in block[1]]
            lines.append("")
        elif kind == "list":
            lines += ["- " + _md_inline(item) for item in block[1]]
            lines.append("")
        elif kind == "table":
            lines.append("| " + " | ".join(block[1]) + " |")
            lines.append("|" + " --- |" * len(block[1]))
            lines += ["| " + " | ".join(_md_inline(cell, in_table=True) for cell in row) + " |" for row in block[2]]
            lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def render_share(result, previous, catalog, strings, css):
    """The copy to share, as one HTML page per language. `result` already holds codes, never names."""
    return {
        language: page.to_html(build(result, previous, catalog, strings, language, share=True), css, Words(strings, language))
        for language in LANGUAGES
    }


def render(result, previous, catalog, strings, css):
    """Every report file's text, by (language, "md" | "html")."""
    reports = {}
    for language in LANGUAGES:
        doc = build(result, previous, catalog, strings, language)
        reports[(language, "md")] = to_markdown(doc)
        reports[(language, "html")] = page.to_html(doc, css, Words(strings, language))
    return reports

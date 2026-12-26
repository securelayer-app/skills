"""The report as a page: render.build()'s blocks in, one self-contained HTML file out.

Pure code, like the renderer: no file, no network, no clock. Every word comes from the blocks or from the words it
is given. The page has no script: what is closed is a <details>, and a link to a closed row lands inside it, which
opens it. The problems are numbered in the report's order; the first ones are open, the others one click away.
"""

import html
import re
import textwrap

STAYS_UP_TO = 12  # problems in the side list
LONG_HISTORY = 12  # lines of "Since the last report" past which its lists are printed last, so page 1 holds problem 1
SIDE_LINE = 32  # characters on a line of the side list, on the short side
SHORT_NAME = 30  # a name this long still fits a line on a phone: it is never cut at a line's end
TARGETS = {"ok": "fine", "unread": "not-checked", "na": "not-applicable"}  # where each count of the opening leads
_REGION = re.compile(r"\b[a-z]{2}(?:-[a-z]+)+-[0-9]+\b")
_COMMENT = re.compile(r"/\*.*?\*/\s*", re.S)

esc = html.escape


def style_sheet(faces, rules):
    """The page's whole style sheet. The typefaces' licence stays in the skill's own file, not in each report."""
    return _COMMENT.sub("", faces) + rules


def _inline(parts):
    """The parts of a sentence, with a region's name and a short name from the account kept on one line."""
    out = []
    for kind, value in parts:
        if kind == "code":
            out.append("<code%s>%s</code>" % (' class="whole"' if len(value) <= SHORT_NAME else "", esc(value)))
        elif kind == "strong":
            out.append("<strong>%s</strong>" % esc(value))
        else:
            out.append(_REGION.sub(r'<span class="whole">\g<0></span>', esc(value)))
    return "".join(out)


def _french_spaces(lines):
    """In French, no line ends on « or starts with », a colon or a question mark. Names from the account are left alone."""
    pieces = re.split(r"(<code.*?</code>)", "\n".join(lines))
    for index in range(0, len(pieces), 2):
        pieces[index] = re.sub(r" (?=[»:;?!])", "&nbsp;", pieces[index].replace("« ", "«&nbsp;"))
    return "".join(pieces).split("\n")


# ---------------------------------------------------------------- the blocks, grouped


def _parts_of(doc):
    """The flat list as the page needs it: the opening, then (key, name, blocks) for each heading."""
    opening, sections = [], []
    for block in doc:
        if block[0] == "heading":
            sections.append((block[2], block[1], []))
        else:
            (sections[-1][2] if sections else opening).append(block)
    return opening, sections


def _grouped(blocks):
    """The blocks under each subheading: [(name, [block, ...])]. What comes before the first one has no name."""
    out = [(None, [])]
    for block in blocks:
        if block[0] == "subheading":
            out.append((block[1], []))
        else:
            out[-1][1].append(block)
    return out if out[0][1] else out[1:]


def _problems_of(sections):
    """Every problem in the report's order: (number, title, its blocks, closed or not)."""
    found = []
    for key, _, blocks in sections:
        if key == "fix":
            found += [(title, own, False) for title, own in _grouped(blocks)]
        elif key == "rest":
            found += [(block[1], block[2], True) for block in blocks if block[0] == "folded"]
    return [(number, *problem) for number, problem in enumerate(found, 1)]


# ---------------------------------------------------------------- the pieces


def _paragraph(block):
    return "<p%s>%s</p>" % (' class="note"' if block[0] == "note" else "", _inline(block[1]))


def _bullets(block):
    return ["<ul>"] + ["<li>" + _inline(item) + "</li>" for item in block[1]] + ["</ul>"]


def _fold(summary, body, heading=False):
    name = "<h3>%s</h3>" % esc(summary) if heading else esc(summary)
    return ['<details class="fold">', "<summary>%s</summary>" % name, *body, "</details>"]


def _target(name):
    """Where a link to a closed row lands. It sits inside the fold, so that the browser opens it, and the style sheet
    puts it at the top of the row, so that the row's name is in view however many lines it takes."""
    return '<span class="target" id="%s"></span>' % name


def _detail(blocks, words):
    """Where and why, then How in its box, then the notes."""
    out = []
    for block in blocks:
        if block[0] == "facts":
            out.append('<dl class="facts">')
            for label, value in block[1]:
                kind = "how" if label == words("fix_how") else "fact"
                out.append('<div class="%s"><dt>%s</dt><dd>%s</dd></div>' % (kind, esc(label), _inline(value)))
            out.append("</dl>")
        else:
            out.append(_paragraph(block))
    return out


def _problem(number, title, blocks, closed, words, alone):
    """One problem. When it is the only one there is no order to show, so it has no number."""
    if alone:
        return ['<article class="problem first alone" id="p1">', "<h3>%s</h3>" % esc(title), *_detail(blocks, words), "</article>"]
    head = '<h3><span class="n">%d</span> <span class="t">%s</span></h3>' % (number, esc(title))
    if not closed:
        kind = "first" if number == 1 else "full"
        return ['<article class="problem %s" id="p%d">' % (kind, number), head, *_detail(blocks, words), "</article>"]
    facts = next(block[1] for block in blocks if block[0] == "facts")
    place = next((value for label, value in facts if label == words("fix_where")), None)
    shown = '<span class="w">%s</span>' % _inline(place) if place else ""
    body = [_target("p%d" % number), '<div class="detail">', *_detail(blocks, words), "</div>"]
    return ['<details class="problem closed">', "<summary>%s%s</summary>" % (head, shown), *body, "</details>"]


def _order_lists(problems, words):
    """The list of problems, twice: beside the page on a wide screen, one closed line above problem 1 elsewhere.

    Only one of the two is ever displayed, so neither a keyboard nor a screen reader meets both."""
    if len(problems) < 2:
        return [], []
    name = esc(words("order_name", n=len(problems)))
    items, before = ["<ol>"], False
    for number, title, _, closed in problems:
        gap = ' class="next"' if closed and not before else ""  # a little room before the first closed one
        before = closed
        items.append('<li%s><a href="#p%d"><span class="n">%d</span> <span>%s</span></a></li>' % (gap, number, number, esc(title)))
    items.append("</ol>")
    side = '<nav class="order side" aria-label="%s">' % name
    if len(problems) <= STAYS_UP_TO:
        # It stays in view when the window can hold all of it: --rows and --lines, how many lines it takes at most,
        # tell the style sheet its height. In a shorter window, and past 12 problems, it goes with the page.
        lines = sum(len(textwrap.wrap(title, SIDE_LINE)) for _, title, _, _ in problems)
        side = '<nav class="order side stays" style="--rows: %d; --lines: %d" aria-label="%s">' % (len(problems), lines, name)
    return (
        [side, '<p class="order-name">%s</p>' % name, *items, "</nav>"],
        ['<nav class="order line" aria-label="%s">' % name, "<details>", "<summary>%s</summary>" % name, *items, "</details>", "</nav>"],
    )


def _opening(opening):
    """The title, the sample's line when there is one, then the account, the result and the note on codes."""
    title, sample, account, codes, said = "", [], [], [], []
    for block in opening:
        part = block[2] if len(block) > 2 else None
        if block[0] == "title":
            title = block[1]
        elif block[0] == "lead":
            said.append('<p class="lead">%s</p>' % _inline(block[1]))
        elif block[0] == "counts":  # one line each, each a link to its block
            said.append('<ul class="counts">')
            said += ['<li><a href="#%s">%s</a></li>' % (TARGETS[key], esc(sentence)) for key, sentence in block[1]]
            said.append("</ul>")
        elif part == "sample":
            sample.append('<p class="sample-line">%s</p>' % _inline(block[1]))
        elif part == "account":
            before, name, after = block[1]  # ", 8 December 2026": the date never breaks
            day = after[1].lstrip(", ")
            account.append('<p class="account">%s, <span class="whole">%s</span></p>' % (_inline([before, name]), esc(day)))
        elif part == "codes":
            codes.append('<p class="codes">%s</p>' % _inline(block[1]))
        else:
            said.append(_paragraph(block))
    result = ['<div class="result">', *account, '<div class="said">', *said, "</div>", *codes, "</div>"]
    return ["<header>", "<h1>%s</h1>" % esc(title), *sample, *result, "</header>"]


def _printed_last(sections):
    """On paper every fold is open: a long history would push problem 1 to page 3. Its lists then go to the end."""
    for key, name, blocks in sections:
        if key == "since" and sum(len(block[1]) for block in blocks if block[0] == "list") > LONG_HISTORY:
            body = ['<section class="block history on-paper">', "<h2>%s</h2>" % esc(name), '<div class="col">']
            for title, own in _grouped(blocks)[1:]:
                body += ["<h3>%s (%d)</h3>" % (esc(title), len(own[0][1])), *_bullets(own[0])]
            return body + ["</div>", "</section>"]
    return []


# ---------------------------------------------------------------- the blocks, one by one


def _since(blocks, words, last):
    out, lists = [], [group for group in _grouped(blocks) if group[0] is not None]
    for block in blocks:
        if block[0] == "para":
            where = ' <span class="on-paper">%s</span>' % esc(words.counted("since_last", len(lists))) if last else ""
            out.append("<p>%s%s</p>" % (_inline(block[1]), where))
    for name, own in lists:
        out += _fold("%s (%d)" % (name, len(own[0][1])), _bullets(own[0]), heading=True)
    return out


def _fine(blocks, words):
    rows = blocks[0][1]
    body = [_target(TARGETS["ok"]), '<ul class="rows">']
    body += ['<li><span class="status fine">%s</span> <span>%s</span></li>' % (esc(words.status["ok"]), _inline(row)) for row in rows]
    return _fold(words.counted("ok", len(rows)), body + ["</ul>"])


def _unread(blocks, words):
    out = ['<ul class="rows unread">']
    for title, reason, *rest in blocks[0][1]:
        reason = ("text", reason[1][len(words.colon):])  # the reason goes under the title, without the colon
        out.append(
            '<li><span class="status not-checked">%s</span> <div><h3>%s</h3><p>%s</p></div></li>'
            % (esc(words.status["not_checked"]), esc(title[1]), _inline([reason, *rest]))
        )
    return out + ["</ul>"]


def _questions(blocks):
    out = []
    for name, own in _grouped(blocks):
        out += [_paragraph(block) for block in own] if name is None else _fold(name, _bullets(own[0]), heading=True)
    return out


def _plain(blocks):
    out = []
    for block in blocks:
        if block[0] == "folded":  # what does not apply to the account
            out += _fold(block[1], [_target(TARGETS["na"]), *_bullets(block[2][0])])
        else:
            out.append(_paragraph(block))
    return out


def _section(key, blocks, problems, line, words, last):
    alone = len(problems) == 1
    if key == "fix":
        return line + [part for problem in problems if not problem[3] for part in _problem(*problem, words, alone)]
    if key == "rest":
        closed = [part for problem in problems if problem[3] for part in _problem(*problem, words, alone)]
        return [_paragraph(block) for block in blocks if block[0] == "para"] + ['<div class="closed-rows">', *closed, "</div>"]
    if key == "since":
        return _since(blocks, words, last)
    if key == "ok":
        return _fine(blocks, words)
    if key == "unread":
        return _unread(blocks, words)
    return _questions(blocks) if key == "deeper" else _plain(blocks)


def to_html(doc, css, words):
    """The whole file. `css` is style_sheet()'s answer, `words` the renderer's words of the report's language."""
    opening, sections = _parts_of(doc)
    problems = _problems_of(sections)
    side, line = _order_lists(problems, words)
    last = _printed_last(sections)
    body = _opening(opening) + ['<div class="body">', *side, '<div class="blocks">']
    for key, name, blocks in sections:
        anchor = ' id="%s"' % TARGETS["unread"] if key == "unread" else ""
        kind = key + (" listed-last" if key == "since" and last else "")
        body += ['<section class="block %s"%s>' % (kind, anchor), "<h2>%s</h2>" % esc(name), '<div class="col">']
        body += _section(key, blocks, problems, line, words, bool(last)) + ["</div>", "</section>"]
    body += last + ["</div>", "</div>"]
    head = [
        "<!doctype html>",
        '<html lang="%s">' % esc(words.language),
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="color-scheme" content="light dark">',
        "<title>%s</title>" % esc(opening[0][1]),
        "<style>",
        css.strip().replace("</", "<\\/"),
        "</style>",
        "</head>",
        "<body>",
        "<main>",
    ]
    return "\n".join(head + (_french_spaces(body) if words.language == "fr" else body) + ["</main>", "</body>", "</html>", ""])

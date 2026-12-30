"""A last look at the finished report, before anyone reads it: counts add up, links work, code samples match the
files. scrub() removes anything that still looks like a secret."""
import html
import re
from pathlib import Path

_KEEP = re.compile(r"(<(?:style|script)>.*?</(?:style|script)>|<[^>]*>)", re.S)


def visible(page):
    """The page without styles, scripts and embedded images."""
    return re.sub(r"<(style|script)>.*?</\1>|data:image/[^\"']+", "", page, flags=re.S)


def blank(text, secrets, token_formats):
    """(text without what looks like a secret, how many were blanked)."""
    count = 0
    # only values that cannot be an ordinary word, so the report's own wording is never touched
    for s in sorted((s for s in secrets if len(s) >= 8 and not s.isalpha()), key=len, reverse=True):
        text, n = re.subn(re.escape(s), "[redacted]", text, flags=re.I)
        count += n
    text, n = token_formats.subn("[redacted]", text)
    return text, count + n


def scrub(page, secrets, token_formats):
    """blank() over a finished page: its text and attribute values, not styles, scripts or embedded images."""
    count = 0

    def clean(escaped):
        nonlocal count
        text, n = blank(html.unescape(escaped), secrets, token_formats)
        count += n
        return html.escape(text) if n else escaped

    attribute = lambda m: m[0] if m[2].startswith("data:image") else f"={m[1]}{clean(m[2])}{m[1]}"
    parts = _KEEP.split(page)
    for i, part in enumerate(parts):
        if not i % 2:
            parts[i] = clean(part)
        elif not part.startswith(("<style", "<script")):
            parts[i] = re.sub(r"""=(["'])(.*?)\1""", attribute, part, flags=re.S)
    return "".join(parts), count


def check(page, findings, root, mask):
    """Problems that mark the report as a draft."""
    text = visible(page)
    problems = []
    targets = set(re.findall(r"\bid=['\"]([^'\"]+)", text))
    dead = sorted(set(re.findall(r"href=['\"]#([^'\"]+)", text)) - targets)
    if dead:
        problems.append(f"{len(dead)} link(s) lead nowhere: {', '.join(dead[:5])}")
    shown = [f for f in findings if f["status"] != "false-positive"]
    missing = [f["did"] for f in shown if f.get("did") and f"f-{f['did']}" not in targets]
    total = re.search(r"This report records <strong>(\d+) findings", text)
    if missing or not total or int(total[1]) != len(shown):
        problems.append(f"the counts do not match the {len(shown)} findings listed")
    stale = []
    for f in shown:
        for ev in f.get("evidence") or []:
            m = re.match(r"(.*):(\d+)(?:-(\d+))?$", ev["loc"])
            if not m or f.get("carried"):
                continue
            try:
                lines = (Path(root) / m[1]).read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                stale.append(ev["loc"])
                continue
            now = mask("\n".join(l[:2000] for l in lines[int(m[2]) - 1:int(m[3] or m[2])]), m[1]).split("\n")
            # a redacted line may differ from a fresh mask; anything else must be the same text
            if any("[redacted]" not in a and a[:200] != b[:200] for a, b in zip(ev["code"].split("\n"), now)):
                stale.append(ev["loc"])
    if stale:
        problems.append(f"code sample(s) no longer match the file: {', '.join(stale[:5])}")
    return problems

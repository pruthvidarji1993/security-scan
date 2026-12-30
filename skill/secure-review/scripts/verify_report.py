"""A last look at the finished report, before anyone reads it: counts add up, links work, code samples match the
files, and no secret is visible."""
import re
from pathlib import Path


def visible(page):
    """The page without styles, scripts and embedded images."""
    return re.sub(r"<(style|script)>.*?</\1>|data:image/[^\"']+", "", page, flags=re.S)


def check(page, findings, root, secrets, token_formats, mask):
    """(leaked, problems). `leaked` must stop the report; `problems` mark it as a draft."""
    text = visible(page)
    # only values that cannot be an ordinary word, so the report's own wording never trips this
    strong = [s for s in secrets if len(s) >= 8 and not s.isalpha()]
    leaked = any(s in text for s in strong) or bool(token_formats.search(text))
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
    return leaked, problems

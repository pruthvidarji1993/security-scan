"""Findings history across scans: a finding keeps the same SEC-xx/QLT-xx id, and a report says whether
it is New since the last scan, Still open, or Fixed - instead of every scan starting from zero and every
rerun renumbering everything. One JSON file per project (scan.py: `history/<hash of the repo path>.json`,
independent of the dated `reports/<date>/<project>/` folders, which stay disposable), only written when
`secure_review.py report --history <path>` is given one; without it, behaviour is unchanged.

A finding's identity is (source, rule-or-title, file): stable across runs even though the line number
moves and the display id is renumbered every render. Severity and status are NOT part of the key, so a
finding that the AI review later recategorises (or that gets re-confirmed) is still "the same" finding,
just updated.
"""
import hashlib
import json
from pathlib import Path

PREFIX = {"security": "SEC", "quality": "QLT", "compliance": "CMP"}
# Dropped when writing a finding into history: either regenerated every render (evidence/did text) or
# meaningful only for this run (carried/fixed_at), not something to replay into a future run.
DROP = {"evidence", "hist_status", "carried"}


def path_for(base_dir, project):
    """scan.py: a stable filename for a project path, next to state.json."""
    h = hashlib.sha256(str(project).encode()).hexdigest()[:16]
    d = Path(base_dir) / "history"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{h}.json"


def load(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}


def save(path, hist):
    Path(path).write_text(json.dumps(hist, indent=1))


def key_of(f):
    return "\x1f".join((f.get("source") or "", f.get("rule") or f.get("title") or "", f.get("file") or ""))


def covered(file, mode, changed_files):
    """Whether this run actually looked at `file`, so an absent finding can be called Fixed rather than
    just not checked this time (a diff scan only rechecks the files it touched)."""
    if mode == "full" or changed_files is None:
        return True
    if not file:
        return False  # a whole-project finding (no single file): only a full scan can confirm it is gone
    return file in changed_files


def reconcile(hist, findings, mode, changed_files, today):
    """`findings`: this run's merged, non-false-positive list (severity/status/etc already set, no `did`
    yet). Returns (findings, fixed, counters): `findings` gets `did`/`first_seen`/`hist_status` filled in
    and has prior findings appended that were not in scope this run (carried forward, unchanged); `fixed`
    is prior findings that were in scope and did not reappear."""
    prior, counters = hist.get("findings", {}), dict(hist.get("counters", {}))
    seen = set()
    for f in findings:
        k = key_of(f)
        seen.add(k)
        rec = prior.get(k)
        if rec and rec.get("did"):
            f["did"], f["first_seen"] = rec["did"], rec.get("first_seen", today)
            f["hist_status"] = "reopened" if rec.get("status") == "fixed" else "open"
        else:
            cat = f.get("category", "security")
            counters[cat] = counters.get(cat, 0) + 1
            f["did"], f["first_seen"], f["hist_status"] = f"{PREFIX.get(cat, 'SEC')}-{counters[cat]:02d}", today, "new"
    fixed, carried = [], []
    for k, rec in prior.items():
        if k in seen or rec.get("status") == "fixed":
            continue
        (fixed if covered(rec.get("file"), mode, changed_files) else carried).append(rec)
    for f in carried:
        f["hist_status"] = "open"
    return findings + carried, [{**f, "status": "fixed", "fixed_at": today} for f in fixed], counters


def snapshot(prior, findings, fixed, counters, scans, today):
    """The history file to write after this run: this run's open findings, the ones it just fixed, and
    any already-fixed record from before that nothing here touched (kept so a finding that comes back
    later is recognised as Reopened, with its old id, not reported as brand new)."""
    store = {k: v for k, v in prior.items() if v.get("status") == "fixed"}
    for f in findings:
        store[key_of(f)] = {**{k: v for k, v in f.items() if k not in DROP}, "first_seen": f.get("first_seen", today)}
    for f in fixed:
        store[key_of(f)] = {**{k: v for k, v in f.items() if k not in DROP}, "status": "fixed", "fixed_at": today}
    return {"findings": store, "counters": counters, "scans": scans}

"""Findings history across scans: a finding keeps the same SEC-xx/QLT-xx id, and a report says whether
it is New since the last scan, Still open, or Fixed - instead of every scan starting from zero and every
rerun renumbering everything. One JSON file per project (scan.py: `history/<hash of the repo path>.json`,
independent of the dated `reports/<date>/<project>/` folders, which stay disposable), only written when
`secure_review.py report --history <path>` is given one; without it, behaviour is unchanged.

A finding is looked up by (source, rule-or-title, file): stable across runs even though the line number
moves and the display id is renumbered every render. Severity and status are NOT part of the key, so a
finding that the AI review later recategorises (or that gets re-confirmed) is still "the same" finding,
just updated. One file can hold several findings with the same key (two routes with the same flaw), so
match() then pairs them one to one by the flagged code, the title and the line. Records are stored under
their display id, which is unique; the key is not.
"""
import hashlib
import json
from pathlib import Path

PREFIX = {"security": "SEC", "quality": "QLT", "compliance": "CMP"}
# Dropped when writing a finding into history: either regenerated every render (evidence/did text) or
# meaningful only for this run (carried/fixed_at), not something to replay into a future run.
DROP = {"evidence", "evidence_problem", "hist_status", "carried", "moved_away", "held"}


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


def anchor(line):
    """Short hash of the flagged source line, to recognise it after it moved. Not reversible to the code."""
    line = " ".join((line or "").split())
    return hashlib.sha256(line.encode()).hexdigest()[:12] if line else None


def match(prior, findings, strict=False):
    """{index in findings: prior record}, one to one, best pairs first. `strict`: the key alone is not enough, the
    pair must also share the flagged code or the line."""
    by_key, pairs = {}, []
    for n, rec in enumerate(prior):
        by_key.setdefault(key_of(rec), []).append(n)
    for i, f in enumerate(findings):
        for n in by_key.get(key_of(f), ()):
            rec = prior[n]
            same_code = bool(f.get("anchor")) and f["anchor"] == rec.get("anchor")
            if strict and not (same_code or f.get("line") == rec.get("line")):
                continue
            pairs.append((not same_code, f.get("title") != rec.get("title"), rec.get("status") == "fixed",
                          abs((f.get("line") or 0) - (rec.get("line") or 0)), n, i))
    out, used = {}, set()
    for *_, n, i in sorted(pairs):
        if i not in out and n not in used:
            out[i] = prior[n]
            used.add(n)
    return out


def covered(file, mode, changed_files):
    """Whether this run actually looked at `file`, so an absent finding can be called Fixed rather than
    just not checked this time (a diff scan only rechecks the files it touched)."""
    if mode == "full" or changed_files is None:
        return True
    if not file:
        return False  # a whole-project finding (no single file): only a full scan can confirm it is gone
    return file in changed_files


def reconcile(hist, findings, mode, changed_files, today, rechecked=None, dismissed=()):
    """`findings`: this run's merged, non-false-positive list (severity/status/etc already set, no `did`
    yet). Returns (findings, fixed, counters): `findings` gets `did`/`first_seen`/`hist_status` filled in
    and has prior findings appended that were not in scope this run (carried forward, unchanged); `fixed`
    is prior findings that were in scope and did not reappear. `rechecked(record)`: whether the check that
    found it ran again on that place; when it did not, the finding stays open. `dismissed`: this run's false
    positives; an earlier finding that matches one is dropped, because it was never a problem to fix."""
    prior = [r for r in hist.get("findings", {}).values() if r.get("did")]
    counters = dict(hist.get("counters", {}))
    matched = match(prior, findings)
    seen = {r["did"] for r in matched.values()}
    for i, f in enumerate(findings):
        rec = matched.get(i)
        if rec:
            f["did"], f["first_seen"] = rec["did"], rec.get("first_seen", today)
            f["hist_status"] = "reopened" if rec.get("status") == "fixed" else "open"
        else:
            cat = f.get("category", "security")
            counters[cat] = counters.get(cat, 0) + 1
            f["did"], f["first_seen"], f["hist_status"] = f"{PREFIX.get(cat, 'SEC')}-{counters[cat]:02d}", today, "new"
    unseen = [r for r in prior if r["did"] not in seen and r.get("status") != "fixed"]
    dismissed = list(dismissed)
    sure = match(unseen, dismissed, strict=True)
    gone = {r["did"] for r in sure.values()}
    # A dismissal that only shares the rule and file may or may not be about that record: it is neither removed
    # nor called Fixed.
    held = {r["did"] for r in match([r for r in unseen if r["did"] not in gone],
                                    [f for i, f in enumerate(dismissed) if i not in sure]).values()}
    fixed, carried = [], []
    for rec in prior:
        if rec["did"] in seen or rec.get("status") == "fixed":
            continue
        if rec["did"] in gone:
            continue
        done = covered(rec.get("file"), mode, changed_files) if rechecked is None else rechecked(rec)
        if done and rec["did"] not in held:
            fixed.append(rec)
        else:  # its F001/A001 id belongs to the earlier scan and would clash with this scan's ids
            carried.append({**{k: v for k, v in rec.items() if k != "id"}, "hist_status": "open", "carried": True,
                            **({"held": True} if rec["did"] in held else {})})
    return findings + carried, [{**f, "status": "fixed", "fixed_at": today} for f in fixed], counters


def snapshot(prior, findings, fixed, counters, scans, today):
    """The history file to write after this run: this run's open findings, the ones it just fixed, and
    any already-fixed record from before that nothing here touched (kept so a finding that comes back
    later is recognised as Reopened, with its old id, not reported as brand new)."""
    store = {v["did"]: v for v in prior.values() if v.get("status") == "fixed" and v.get("did")}
    for f in findings:
        store[f["did"]] = {**{k: v for k, v in f.items() if k not in DROP}, "first_seen": f.get("first_seen", today)}
    for f in fixed:
        store[f["did"]] = {**{k: v for k, v in f.items() if k not in DROP}, "status": "fixed", "fixed_at": today}
    return {"findings": store, "counters": counters, "scans": scans}

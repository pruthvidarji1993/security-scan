"""Two checks that need no tool: framework versions past their end of support, and basic code health."""
import datetime
import json
import re

# End-of-support dates from https://endoflife.date, read on CHECKED_ON. Refresh this table with new releases.
CHECKED_ON = datetime.date(2026, 12, 30)
EOL = {
    "Next.js": {"11": "2022-01-27", "12": "2022-11-21", "13": "2024-12-21", "14": "2025-10-26", "15": "2027-01-31", "16": "2027-10-22"},
    "Node.js": {"16": "2023-09-11", "17": "2022-06-01", "18": "2025-04-30", "19": "2023-06-01", "20": "2026-04-30",
                "21": "2024-06-01", "22": "2027-04-30", "23": "2025-06-01", "24": "2028-04-30", "25": "2026-06-01", "26": "2029-04-30"},
    "Angular": {"11": "2022-05-11", "12": "2022-11-12", "13": "2023-05-04", "14": "2023-11-18", "15": "2024-05-18", "16": "2024-11-08",
                "17": "2025-05-15", "18": "2025-11-21", "19": "2026-05-19", "20": "2026-11-28", "21": "2027-06-30", "22": "2028-06-30"},
    "Vue": {"2.6": "2022-07-01", "2.7": "2023-12-31"},
    "Nuxt": {"2": "2024-06-30", "3": "2026-07-31"},
    "NestJS": {"10": "2025-01-16"},
    "Django": {"3.2": "2024-04-01", "4.0": "2023-04-01", "4.1": "2023-12-01", "4.2": "2026-04-07", "5.0": "2025-04-02",
               "5.1": "2025-12-03", "5.2": "2028-04-30", "6.0": "2027-04-30", "6.1": "2027-12-31"},
    "Laravel": {"6": "2022-09-06", "8": "2023-01-24", "9": "2024-02-06", "10": "2025-02-04", "11": "2026-03-12",
                "12": "2027-02-24", "13": "2028-03-17"},
    "PHP": {"7.4": "2022-11-28", "8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31", "8.3": "2027-12-31",
            "8.4": "2028-12-31", "8.5": "2029-12-31"},
}
NPM = {"next": "Next.js", "@angular/core": "Angular", "vue": "Vue", "nuxt": "Nuxt", "@nestjs/core": "NestJS"}
BY_MINOR = {"Vue", "Django", "PHP"}


def version_of(framework, spec):
    """The release line a version spec pins: "14" for ^14.2.1, "4.2" for ==4.2.3. A range that allows other lines
    (>=18, ||) says nothing about what is installed."""
    m = re.fullmatch(r"\s*(?:\^|~=?|==|v)?\s*(\d+)(?:\.(\d+|x|\*))?(?:\.[\w*-]+)*\s*", str(spec))
    text = str(spec).strip()
    # where releases are per minor, ^8.1 (and composer ~8.1, pip ~=5.0) also allows later, supported ones
    if m and framework in BY_MINOR and (text.startswith("^") or text.startswith("~") and len(re.findall(r"\.", text)) < 2):
        return None
    if not m:
        return None
    if framework not in BY_MINOR:
        return m[1]
    return f"{m[1]}.{m[2]}" if m[2] and m[2].isdigit() else None


def newest_allowed(framework, spec):
    """For a range over minor releases (^8.1, ~=4.2): the line it allows that is supported longest."""
    m = re.fullmatch(r"\s*(?:\^|~=?)\s*(\d+)\.(\d+)(?:\.[\w*-]+)*\s*", str(spec))
    if not m or framework not in BY_MINOR:
        return None
    lines = [l for l in EOL[framework] if l.split(".")[0] == m[1] and int(l.split(".")[1]) >= int(m[2])]
    return max(lines, key=EOL[framework].get) if lines else None


def declared(root, project):
    """[(framework, spec, manifest)] of one sub-project."""
    d, out = root / project, []

    def read(name):
        try:
            return (d / name).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return ""

    def parse(name):
        try:
            v = json.loads(read(name) or "{}")
            return v if isinstance(v, dict) else {}
        except (ValueError, RecursionError):
            return {}

    rel = lambda name: name if project == "." else f"{project}/{name}"
    pkg = parse("package.json")
    obj = lambda v: v if isinstance(v, dict) else {}
    deps = {**obj(pkg.get("dependencies")), **obj(pkg.get("devDependencies"))}
    out += [(label, deps[k], rel("package.json")) for k, label in NPM.items() if k in deps]
    node = read(".nvmrc").strip()
    if node:
        out.append(("Node.js", node, rel(".nvmrc")))
    elif obj(pkg.get("engines")).get("node"):
        out.append(("Node.js", pkg["engines"]["node"], rel("package.json")))
    composer = obj(parse("composer.json").get("require"))
    out += [(label, composer[k], rel("composer.json")) for k, label in (("laravel/framework", "Laravel"), ("php", "PHP")) if k in composer]
    for name in ("requirements.txt",):
        m = re.search(r"(?mi)^\s*django\s*(?:\[[^\]]*\])?\s*((?:==|~=)\s*[\w.*]+)", read(name))
        if m:
            out.append(("Django", m[1], rel(name)))
    return out


def support(root, projects, today=None):
    """([{framework, version, project, status, date}], findings as dicts). Status: supported, ending, ended, unknown."""
    today = today or datetime.date.today()
    rows, found = [], []
    for p in projects:
        for framework, spec, manifest in declared(root, p["path"]):
            line = version_of(framework, spec)
            ranged = not line and bool(newest_allowed(framework, spec))
            line = line or newest_allowed(framework, spec)
            date = EOL[framework].get(line) if line else None
            end = datetime.date.fromisoformat(date) if date else None
            status = "unknown" if not end else "ended" if end < today else "ending" if (end - today).days <= 90 else "supported"
            if ranged and status != "ended":  # an older, ended release may be installed; the range does not say
                status, date = "unknown", None
            rows.append({"framework": framework, "version": str(spec)[:30], "file": manifest, "status": status, "date": date or ""})
            if status in ("ended", "ending"):
                found.append({"rule": f"{framework.lower().replace('.', '')}-{line}",  # no status: ending -> ended is the same finding
                              "severity": "medium" if status == "ended" else "low",
                              "title": f"{framework} {line} {'is past' if status == 'ended' else 'is close to'} its end of support ({date})",
                              "file": manifest, "detail": f"{manifest} declares {framework} {spec}. After {date} it gets no security fixes "
                              f"(endoflife.date, read {CHECKED_ON}).", "fix": f"Plan an upgrade to a supported {framework} release."})
    return rows, found


CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".vue", ".py", ".php", ".java", ".kt", ".swift", ".dart", ".go", ".rb", ".cs"}
TEST_RX = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|androidTest)/|[._-](test|spec)\.|(Test|Tests)\.(java|kt|swift|php|cs)$|(^|/)test_[^/]*\.py$")


def code_health(root, files):
    """Very large files and a project with no tests, as quality findings."""
    code = [f for f in files if (root / f).suffix.lower() in CODE_EXT and ".min." not in f]
    found = []
    large = []
    for f in code:
        try:
            with open(root / f, "rb") as fh:
                n = sum(1 for _ in fh)
        except OSError:
            continue
        if n > 1000 and not TEST_RX.search(f):
            large.append((n, f))
    if large:
        large.sort(reverse=True)
        found.append({"rule": "very-large-files", "severity": "low", "title": f"{len(large)} source file(s) have more than 1,000 lines",
                      "file": None, "detail": ", ".join(f"{f} ({n} lines)" for n, f in large[:10]),
                      "fix": "Split them by job; large files are hard to review and test."})
    if len(code) >= 20 and not any(TEST_RX.search(f) for f in code):
        found.append({"rule": "no-tests", "severity": "medium", "title": "No test files were found", "file": None,
                      "detail": f"{len(code)} source files and none that looks like a test (by folder or file name).",
                      "fix": "Start with tests for login, permissions and money flows."})
    return found

#!/usr/bin/env python3
"""secure-review runner. Stdlib only, so the skill folder can be copied into any repo.

  scan     detect stacks, install pinned scanners on demand, run them, write scan.json
  report   merge scan.json + review.json into report.html and print the developer list
  selftest check detection, normalisers, diff scoping and HTML escaping offline
"""
import argparse
import base64
import datetime
import hashlib
import html
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

PY_PINS = {"pip-audit": "2.10.1", "bandit": "1.9.4", "semgrep": "1.182.1"}
GITLEAKS = "8.30.1"
OSV = "2.6.0"
WSV = "web-secure-verification@1.0.2"
HOME = Path(os.environ.get("SECURE_REVIEW_HOME") or Path.home() / ".cache" / "secure-review")
WIN = os.name == "nt"

SKIP_DIRS = {"node_modules", "venv", "dist", "build", "out", "coverage", "__pycache__", "site-packages",
             "vendor", "Pods", "DerivedData", "target", ".next", ".nuxt", ".output", "_next", "chunks",
             ".svelte-kit", ".turbo", ".angular", ".parcel-cache", "storybook-static"}
SKIP_SCAN_DIRS = {"alembic", "tests", "test", "__tests__", "scripts"}
# Build output by file name: app.min.js, 4.chunk.js, main.4f3a2b1c.js (also catches committed build folders).
BUNDLED_NAME = re.compile(r"\.(min|chunk|bundle)\.|[.-][0-9a-f]{8,}\.(m?js|css)(\.map)?$|"
                          r"\.(map|css|scss|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot)$", re.I)
MANIFESTS = re.compile(r"(^|/)(package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|"
                       r"pyproject\.toml|poetry\.lock|Pipfile(\.lock)?|uv\.lock|composer\.(json|lock)|"
                       r"Podfile(\.lock)?|Package\.resolved|pubspec\.(yaml|lock)|pom\.xml|(buildscript-)?gradle\.lockfile)$")
# Ecosystems osv-scanner audits; npm and PyPI are covered by web-secure-verification and pip-audit,
# except npm on a fresh clone (no node_modules), where osv-scanner reads the lockfile instead.
OSV_STACKS = {"php", "ios", "flutter", "jvm", "android"}
NODE_LOCKS = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")
SEVERITIES = ["critical", "high", "medium", "low", "info"]
# Scanners in web-secure-verification that report code quality, not security.
WSV_QUALITY = {"outdated", "hydration", "bundle", "rsc-boundary"}
WSV_OWASP = {"npm-audit": "A06", "deprecated": "A06", "outdated": "A06", "secrets": "A07",
             "code-security": "A03", "nextjs": "A05", "source-maps": "A05", "supply-chain": "A08"}
OWASP = {"A01": "Broken Access Control", "A02": "Cryptographic Failures", "A03": "Injection",
         "A04": "Insecure Design", "A05": "Security Misconfiguration",
         "A06": "Vulnerable and Outdated Components", "A07": "Identification and Authentication Failures",
         "A08": "Software and Data Integrity Failures", "A09": "Security Logging and Monitoring Failures",
         "A10": "Server-Side Request Forgery"}
# OWASP Mobile Top 10 (2024). Shown for mobile projects only; root/jailbreak detection is M7.
MOBILE_STACKS = {"flutter", "react-native", "android", "ios"}
MOBILE = {"M1": "Improper Credential Usage", "M2": "Inadequate Supply Chain Security",
          "M3": "Insecure Authentication / Authorization", "M4": "Insufficient Input / Output Validation",
          "M5": "Insecure Communication", "M6": "Inadequate Privacy Controls",
          "M7": "Insufficient Binary Protections (root / jailbreak detection, obfuscation, tamper checks)",
          "M8": "Security Misconfiguration", "M9": "Insecure Data Storage", "M10": "Insufficient Cryptography"}
CWE_MOBILE = {259: "M1", 321: "M1", 798: "M1", 287: "M3", 306: "M3", 862: "M3", 863: "M3", 20: "M4", 78: "M4",
              79: "M4", 89: "M4", 749: "M4", 295: "M5", 319: "M5", 359: "M6", 693: "M7", 919: "M7",
              16: "M8", 209: "M8", 489: "M8", 926: "M8", 200: "M9", 312: "M9", 530: "M9", 532: "M9", 922: "M9",
              326: "M10", 327: "M10", 328: "M10", 330: "M10", 338: "M10", 1104: "M2", 494: "M2"}
# Any of these in the app means it has some root / jailbreak / tamper check (library or hand-written).
RESILIENCE_RX = re.compile(r"(?i)jailbreak|jail[-_]?monkey|rootbeer|root[-_]?detect|isDeviceRooted|isRooted|"
                           r"safe[_-]?device|freerasp|talsec|IOSSecuritySuite|PlayIntegrity|SafetyNet|AppAttest|"
                           r"DCAppAttest|/Applications/Cydia\.app|cydia://|/system/(x?bin)/su\b")
RESILIENCE_EXT = (".kt", ".java", ".swift", ".m", ".mm", ".dart", ".gradle", ".kts", ".yaml", ".json", ".js", ".jsx",
                  ".ts", ".tsx", ".plist", "Podfile")

CWE_OWASP = {22: "A01", 200: "A01", 284: "A01", 285: "A01", 352: "A01", 601: "A01", 639: "A01",
             295: "A02", 319: "A02", 326: "A02", 327: "A02", 328: "A02", 330: "A02", 338: "A02",
             20: "A03", 74: "A03", 77: "A03", 78: "A03", 79: "A03", 89: "A03", 94: "A03", 95: "A03",
             643: "A03", 1336: "A03", 209: "A04", 16: "A05", 489: "A05", 611: "A05", 1104: "A06",
             259: "A07", 287: "A07", 384: "A07", 521: "A07", 798: "A07", 494: "A08", 502: "A08",
             829: "A08", 117: "A09", 778: "A09", 918: "A10"}


def run(cmd, cwd=None, timeout=1800):
    try:
        p = subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"


def tail(text, n=200):
    """The line worth showing from a tool's stderr: its first ERROR line, else its last line."""
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    line = next((l for l in lines if l.upper().startswith("ERROR")), lines[-1] if lines else "no output")
    return line[:n]


def finding(source, rule, severity, title, file=None, line=None, detail="", fix="", owasp=None, cwe=None,
            category="security"):
    return {"source": source, "rule": rule, "severity": severity if severity in SEVERITIES else "medium",
            "title": title, "file": file, "line": line, "detail": detail, "fix": fix, "owasp": owasp,
            "cwe": cwe, "category": category}


# ---- stack detection ------------------------------------------------------

def detect(root):
    projects = []
    for dirpath, dirs, files in os.walk(root):
        rel = Path(dirpath).relative_to(root)
        dirs[:] = [] if len(rel.parts) >= 3 else sorted(
            d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        stacks = set()
        if "package.json" in files:
            try:
                pkg = json.loads(Path(dirpath, "package.json").read_text(encoding="utf-8"))
            except (ValueError, OSError):
                pkg = {}
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            if deps or "workspaces" not in pkg:  # a bare workspace root: its packages are scanned on their own
                stacks.add("node")
            if "next" in deps:
                stacks |= {"next", "react"}  # Next.js is React: both checklists apply
            elif deps.keys() & {"react", "react-dom", "react-native"}:
                stacks.add("react")
            if deps.keys() & {"express", "@nestjs/core", "fastify", "koa", "hono", "@hapi/hapi"}:
                stacks.add("node-api")
            if "react-native" in deps:
                stacks.add("react-native")
            if "nuxt" in deps:
                stacks |= {"nuxt", "vue"}
            elif "vue" in deps:
                stacks.add("vue")
            if "@angular/core" in deps:
                stacks.add("angular")
        py_files = [f for f in files if f in {"pyproject.toml", "Pipfile", "setup.py", "setup.cfg"}
                    or (f.startswith("requirements") and f.endswith(".txt"))]
        if py_files:
            stacks.add("python")
            text = " ".join(Path(dirpath, f).read_text(encoding="utf-8", errors="ignore").lower() for f in py_files)
            stacks |= {fw for fw in ("django", "flask", "fastapi") if fw in text}
        if "pubspec.yaml" in files and re.search(r"^\s+sdk:\s*flutter\b", Path(dirpath, "pubspec.yaml").read_text(
                encoding="utf-8", errors="ignore"), re.M):
            stacks.add("flutter")
        if "Dockerfile" in files:
            stacks.add("docker")
        if "composer.json" in files:
            stacks.add("php")
        if {"Podfile", "Package.swift"} & set(files) or any(d.endswith(".xcodeproj") for d in dirs):  # native iOS, also the ios/ of React Native and Flutter
            stacks.add("ios")
        gradle = [f for f in files if f in {"build.gradle", "build.gradle.kts"}]
        if "pom.xml" in files or gradle:  # Maven / Gradle: an Android module, or a Java/Kotlin service
            text = " ".join(Path(dirpath, f).read_text(encoding="utf-8", errors="ignore") for f in gradle)
            stacks.add("android" if "com.android." in text else "jvm")
        if stacks:
            projects.append({"path": rel.as_posix() if rel.parts else ".", "stacks": sorted(stacks)})
    return projects


# ---- git scope ------------------------------------------------------------

def default_base(root):
    best = None
    for ref in ("origin/develop", "origin/main", "origin/master", "develop", "main", "master"):
        code, out, _ = run(["git", "rev-list", "--count", f"{ref}..HEAD"], cwd=root)
        if code == 0 and (best is None or int(out) < best[1]):
            best = (ref, int(out))
    return best[0] if best else None


def changed_files(root, base):
    files = set()
    for args in (["diff", "--relative", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD"],
                 ["diff", "--relative", "--name-only", "--diff-filter=ACMR", "HEAD"],
                 ["ls-files", "--others", "--exclude-standard"]):
        code, out, _ = run(["git", *args], cwd=root)
        if code == 0:
            files |= {line.strip() for line in out.splitlines() if line.strip()}
    return {f for f in files if (root / f).is_file()}


TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|__mocks__|mocks?|fixtures?|testdata|cypress)/|"
                       r"(^|/)(test_[^/]*|conftest\.py|[^/]*(\.|_)(test|spec)\.[a-z]+)$", re.I)


def is_secret_finding(f):
    return f.get("source") == "gitleaks" or bool(SECRET_HINT.search(f.get("rule") or ""))


def git_ignored(root, files):
    if not files:
        return set()
    p = subprocess.run(["git", "check-ignore", "--stdin"], cwd=root, input="\n".join(sorted(files)),
                       capture_output=True, text=True)
    return {l.strip() for l in p.stdout.splitlines() if l.strip()}


def in_scope(f, changed, deps_changed):
    if f.get("source") == "gitleaks" and "Committed in" in f.get("detail", ""):
        return True  # found in a commit on this branch; the file may since be deleted
    return f["file"] in changed if f.get("file") else deps_changed


def exclude_output(root):
    """Keep reports out of git without touching the project's .gitignore."""
    code, out, _ = run(["git", "rev-parse", "--git-path", "info/exclude"], cwd=root)
    if code != 0:
        return
    path = (root / out.strip()).resolve()
    text = path.read_text() if path.exists() else ""
    if ".secure-review/" not in text.split():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + ("" if text.endswith("\n") or not text else "\n") + ".secure-review/\n")


# ---- tool installation ----------------------------------------------------

def download(url):
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.read()
    except Exception:  # python.org macOS builds often lack CA certs; curl uses the system store
        p = subprocess.run(["curl", "-fsSL", "--connect-timeout", "15", "--max-time", "120", url],
                           capture_output=True, timeout=150)
        if p.returncode != 0:
            raise RuntimeError(f"download failed: {url} {tail(p.stderr.decode(errors='ignore'))}")
        return p.stdout


def venv_bin(name):
    return HOME / "venv" / ("Scripts" if WIN else "bin") / (name + (".exe" if WIN else ""))


_py_ready = None


def ensure_py_tools(tools):
    global _py_ready
    if _py_ready is not None:
        return _py_ready
    marker = HOME / "venv" / "secure-review-pins.json"
    if marker.exists() and json.loads(marker.read_text()) == PY_PINS:
        _py_ready = True
        return True
    if sys.version_info < (3, 10):
        tools.append(tool("python-tools", ".", "skipped", "bandit/pip-audit/semgrep need Python 3.10+; "
                          f"this is {platform.python_version()}"))
        _py_ready = False
        return False
    print(f"installing {', '.join(PY_PINS)} into {HOME / 'venv'} (one time)...", flush=True)
    code, _, err = run([sys.executable, "-m", "venv", HOME / "venv"])
    if code == 0:
        code, _, err = run([venv_bin("python"), "-m", "pip", "install", "-q", "--disable-pip-version-check",
                            *[f"{k}=={v}" for k, v in PY_PINS.items()]], timeout=1800)
    if code != 0:
        tools.append(tool("python-tools", ".", "failed", f"install failed: {tail(err)}"))
        _py_ready = False
        return False
    marker.write_text(json.dumps(PY_PINS))
    _py_ready = True
    return True


def ensure_binary(name, version_args, minimum, fetch):
    """Cached pinned binary, else one already on PATH, else a verified download, else Homebrew."""
    exe = HOME / "bin" / (name + (".exe" if WIN else ""))
    if exe.exists():
        return exe
    on_path = shutil.which(name)
    if on_path and version_at_least(" ".join(run([on_path, *version_args])[1:]), minimum):
        return on_path
    try:
        print(f"installing {name} into {exe.parent} (one time)...", flush=True)
        blob = fetch()
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_bytes(blob)
        exe.chmod(0o755)
        return exe
    except Exception as e:
        # Some networks block GitHub's release-asset host; Homebrew pulls from its own CDN.
        if not shutil.which("brew"):
            raise
        print(f"{e}; trying brew install {name}...", flush=True)
        code, _, err = run(["brew", "install", name], timeout=900)
        if code != 0 or not shutil.which(name):
            raise RuntimeError(f"{e}; brew install failed: {tail(err)}")
        return shutil.which(name)


def version_at_least(text, minimum):
    m = re.search(r"(\d+)\.(\d+)", text or "")
    return bool(m) and (int(m[1]), int(m[2])) >= minimum


def platform_names(x64):
    os_name = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    arch = {"x86_64": x64, "amd64": x64, "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower())
    if not os_name or not arch:
        raise RuntimeError(f"no prebuilt binary for {platform.system()}/{platform.machine()}")
    return os_name, arch


def verified_download(base, asset, sums_file):
    blob = download(base + asset)
    sums = download(base + sums_file).decode()
    expected = next((l.split()[0] for l in sums.splitlines() if l.split() and l.split()[-1].lstrip("*") == asset), None)
    if expected != hashlib.sha256(blob).hexdigest():
        raise RuntimeError(f"{asset} checksum mismatch - refusing to install")
    return blob


def fetch_gitleaks():
    os_name, arch = platform_names("x64")
    asset = f"gitleaks_{GITLEAKS}_{os_name}_{arch}.{'zip' if WIN else 'tar.gz'}"
    blob = verified_download(f"https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS}/", asset,
                             f"gitleaks_{GITLEAKS}_checksums.txt")
    if WIN:
        return zipfile.ZipFile(io.BytesIO(blob)).read("gitleaks.exe")
    with tarfile.open(fileobj=io.BytesIO(blob)) as t:
        return t.extractfile("gitleaks").read()


def fetch_osv():
    os_name, arch = platform_names("amd64")
    return verified_download(f"https://github.com/google/osv-scanner/releases/download/v{OSV}/",
                             f"osv-scanner_{os_name}_{arch}{'.exe' if WIN else ''}", "osv-scanner_SHA256SUMS")


def ensure_gitleaks():
    return ensure_binary("gitleaks", ["version"], (8, 19), fetch_gitleaks)  # 8.19+ has `dir`/`git`


def ensure_osv():
    return ensure_binary("osv-scanner", ["--version"], (2, 0), fetch_osv)  # 2.x has `scan source`


# Plain-English line per check, shown in the report's "Checks run" table. Add one for every new check.
TOOL_DESC = {
    "supply-chain": "Looks at how your libraries are sourced: unpinned versions, packages pulled from a URL, "
                    "a missing lockfile, and libraries that run code when installed.",
    "web-secure-verification": "Checks JavaScript code and settings for dangerous patterns, leaked keys, "
                               "known-vulnerable or deprecated npm packages.",
    "osv-scanner": "Matches the exact library versions in your lockfile against public vulnerability databases.",
    "bandit": "Scans Python code for risky patterns such as shell commands, weak hashing and hardcoded passwords.",
    "pip-audit": "Matches your Python libraries against known vulnerabilities and lists the fixed versions.",
    "semgrep": "Scans code for known insecure patterns (injection, unsafe file access, weak crypto), "
               "using security rules for your stack.",
    "flutter-checks": "Checks Flutter code and the Android/iOS settings for insecure storage, disabled TLS checks, weak crypto and debug builds.",
    "native-config-checks": "Checks Android and iOS settings (manifest, network config, Info.plist, signing) for debuggable builds, cleartext HTTP and the debug key.",
    "mobile-resilience": "Checks a mobile app for rooted-device / jailbreak / tamper detection (OWASP Mobile M7).",
    "gitleaks": "Searches the code and its git history for passwords, API keys and tokens that were committed.",
    "iac-checks": "Checks Dockerfiles, docker-compose files and Terraform for risky configuration: "
                 "privileged containers, containers running as root, dangerous Linux capabilities, open security "
                 "groups, public storage and unencrypted data.",
    "python-tools": "Installs the Python-based scanners the first time they are needed.",
    "version-support": "Compares framework versions (Next.js, Node.js, Angular, Vue, Nuxt, NestJS, Django, Laravel, PHP) with their end-of-support dates.",
    "code-health": "Looks for very large source files and a project with no tests.",
}


# Report: what each severity level means and what is counted at that level.
SEVERITY_MEANING = {
    "critical": ("Attackers can take over data, accounts or the server now, with little effort.",
                 "Injection reachable without login, any-user-reads-any-record (IDOR), exposed live secrets, authentication bypass.",
                 "Fix before release."),
    "high": ("Serious weakness; exploitable under common conditions or with a normal account.",
             "Missing authorization checks, forged or unverified tokens, SSRF, deprecated packages, known-exploited CVEs.",
             "Fix before release."),
    "medium": ("Real weakness that needs a specific condition, or weakens other defences.",
               "Hardcoded credentials in code, missing CSRF or rate limits, risky settings, missing lockfile, vulnerable but unreachable libraries.",
               "Fix soon."),
    "low": ("Minor hardening gap with little direct impact.",
            "Missing security headers, verbose errors, packages only behind a newer version, best-practice gaps.",
            "Backlog; fix when touching that code."),
}


# What stays unchecked when the tool did not run, and how to get it back (shown in the report).
SKIP_IMPACT = {
    "supply-chain": "Unpinned or URL dependencies, a missing lockfile and install scripts are not checked. Needs a package.json or requirements file.",
    "web-secure-verification": "JavaScript code patterns, keys leaked in code and npm audit/deprecated-package checks are not run. Review the project, install its dependencies, then re-run.",
    "osv-scanner": "Known CVEs in locked dependency versions are not checked. Commit a lockfile (package-lock.json, composer.lock, Gradle/Maven lock), then re-run.",
    "bandit": "Python code patterns (shell calls, weak hashing, hardcoded passwords) are not checked. Runs when Python files are in scope.",
    "pip-audit": "Known CVEs in Python dependencies are not checked. Add a requirements.txt or pyproject.toml with versions.",
    "semgrep": "Insecure code patterns (injection, unsafe file access, weak crypto) are not checked by rules. The AI review still reads the code.",
    "gitleaks": "Secrets committed in code and git history are not searched. Install gitleaks 8.19+ or allow the download, then re-run.",
    "python-tools": "bandit, pip-audit and semgrep did not install, so Python and rule-based checks did not run. Needs Python 3.10+ and network on first run.",
    "flutter-checks": "Flutter insecure storage, disabled TLS checks and weak crypto are not checked.",
    "native-config-checks": "Android manifest, network config, Info.plist and signing settings are not checked.",
    "mobile-resilience": "Root / jailbreak / tamper detection (OWASP Mobile M7) is not checked.",
    "version-support": "Whether the frameworks still get security fixes is not checked.",
    "code-health": "Very large files and missing tests are not checked.",
    "iac-checks": "Dockerfile, docker-compose and Terraform misconfigurations (privileged containers, "
                  "open security groups, public storage) are not checked.",
}


def tool(name, project, status, note="", count=0, **extra):
    """extra: `na=True` when there was nothing for the tool to check, `skipped_rules` for the parts it left out."""
    return {"tool": name, "project": project, "status": status, "note": note, "count": count, **extra}


# ---- normalisers (one per scanner) ----------------------------------------

def norm_wsv(data, prefix):
    out = []
    for result in data.get("results", []):
        scanner = result.get("scanner")
        for i in result.get("issues", []):
            file = i.get("file")
            # ids embed "-<file>-<line>"; strip it so one verdict can cover every instance of a rule
            rule = i.get("ruleId") or (i["id"].split(f"-{file}")[0] if file else i["id"])
            if not file and scanner in ("npm-audit", "deprecated", "outdated", "license"):
                file = "package.json"  # dependency findings have no file; point at the manifest that declares them
            if file and prefix != ".":
                file = f"{prefix}/{file}"
            # The secrets scanner quotes the start of the value; the report may go to a client.
            detail = re.sub(r'Value starts with: "[^"]*"', "Value redacted.", i.get("description", ""))
            sev = i.get("severity")
            if scanner == "deprecated":  # the maintainer stopped fixing it: every future flaw stays open
                sev = "high"
            elif scanner == "outdated":  # a newer version exists; with no CVE that is housekeeping, never High
                sev = "low"
            out.append(finding("web-secure-verification", f"{scanner}:{rule}",
                               sev, i.get("title", ""), file, i.get("line"),
                               detail, i.get("fix", ""), WSV_OWASP.get(scanner),
                               category="quality" if scanner in WSV_QUALITY else
                               "compliance" if scanner == "license" else "security"))
    return out


def norm_bandit(data, root):
    out = []
    for r in data.get("results", []):
        cwe = (r.get("issue_cwe") or {}).get("id")
        sev = r["issue_severity"].lower()
        if r.get("issue_confidence") == "LOW":
            sev = "low"
        # B105-B107 quote the password in the message and the code snippet.
        secret = r["test_id"] in ("B105", "B106", "B107")
        title = re.sub(r"'[^']*'", "'[redacted]'", r["issue_text"]) if secret else r["issue_text"]
        out.append(finding("bandit", r["test_id"], sev, title, rel_path(r["filename"], root),
                           r["line_number"], "" if secret else r.get("code", "").strip()[:300], r.get("more_info", ""),
                           CWE_OWASP.get(cwe), f"CWE-{cwe}" if cwe else None))
    return out


def norm_pip_audit(data, prefix, req):
    # One finding per package: a single upgrade fixes them all, and 65 rows for one Django bump is noise.
    out = []
    version = lambda s: tuple(int(n) for n in re.findall(r"\d+", s))
    for dep in data.get("dependencies", []):
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        cves = [a for v in vulns for a in v.get("aliases", []) if a.startswith("CVE-")]
        ids = ", ".join(cves or [v["id"] for v in vulns])
        # Lowest fix per advisory on any branch; the highest of those clears every advisory.
        fixes = [min(v["fix_versions"], key=version) for v in vulns if v.get("fix_versions")]
        fix = (f"Upgrade {dep['name']} to {max(fixes, key=version)} or later" if fixes
               else f"No fixed version published for {dep['name']}; replace or mitigate")
        out.append(finding("pip-audit", dep["name"], "high",
                           f"Vulnerable dependency: {dep['name']} {dep['version']} ({len(vulns)} advisories)",
                           req if prefix == "." else f"{prefix}/{req}", None, ids[:600],
                           f"{fix} ({prefix}/{req})", "A06"))
    return out


def norm_osv(data, root, keep=()):
    """keep: lockfiles (repo-relative) whose npm/PyPI results are kept because no other tool covers them."""
    out, seen = [], set()
    version = lambda s: tuple(int(n) for n in re.findall(r"\d+", s))
    for result in data.get("results", []):
        src = rel_path(result["source"]["path"], root)
        for p in result.get("packages", []):
            pkg, vulns = p["package"], p.get("vulnerabilities") or []
            key = (pkg["name"], pkg.get("version"))
            if not vulns or (pkg.get("ecosystem") in ("npm", "PyPI") and src not in keep) or key in seen:
                continue
            seen.add(key)
            scores = [float(g["max_severity"]) for g in p.get("groups", []) if g.get("max_severity")]
            top = max(scores, default=None)
            sev = "high" if top is None else "critical" if top >= 9 else "high" if top >= 7 else \
                "medium" if top >= 4 else "low"
            current, fixes = version(pkg.get("version", "")), []
            for v in vulns:
                fixed = [e["fixed"] for a in v.get("affected", []) for r in a.get("ranges", [])
                         for e in r.get("events", []) if "fixed" in e and version(e["fixed"]) > current]
                if fixed:
                    fixes.append(min(fixed, key=version))
            cves = [a for v in vulns for a in v.get("aliases", []) if a.startswith("CVE-")]
            fix = (f"Upgrade {pkg['name']} to {max(fixes, key=version)} or later" if fixes
                   else f"No fixed version published for {pkg['name']}; replace or mitigate")
            out.append(finding("osv-scanner", pkg["name"], sev,
                               f"Vulnerable dependency: {pkg['name']} {pkg.get('version')} ({len(vulns)} advisories)",
                               src, None, ", ".join(sorted(set(cves)) or [v["id"] for v in vulns])[:600],
                               f"{fix} ({src}, {pkg.get('ecosystem')})", "A06"))
    return out


def norm_semgrep(data):
    out = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        owasp = next((o[:3] for o in meta.get("owasp", []) if "2021" in o), None)
        cwe = (meta.get("cwe") or [None])[0]
        sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(r.get("extra", {}).get("severity"), "medium")
        out.append(finding("semgrep", r["check_id"], sev, r["extra"].get("message", "")[:200].strip(),
                           r["path"], r["start"]["line"], r["extra"].get("message", "").strip(),
                           "",  # extra.fix is an autofix code snippet (sometimes just "True"), not advice; the verdict supplies the fix
                           owasp, cwe.split(":")[0] if cwe else None))
    return out


def norm_gitleaks(data, src_root):
    return [finding("gitleaks", x["RuleID"], "critical", f"Secret in source: {x.get('Description') or x['RuleID']}",
                    rel_path(x["File"], src_root), x.get("StartLine"),
                    "Value redacted." + (f" Committed in {x['Commit'][:8]}." if x.get("Commit") else ""),
                    "Rotate the credential, then move it to an environment variable or secret store. "
                    "Removing it from the file does not remove it from git history.", "A07", "CWE-798")
            for x in data or []]


def rel_path(f, root):
    p = Path(f)
    try:
        return (Path(root) / p).resolve().relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        s = p.as_posix()
        return s[2:] if s.startswith("./") else s


# ---- scanner runs ---------------------------------------------------------

def scan_health(root, projects, tools):
    """Framework end of support (security) and basic code health (quality)."""
    import health
    rows, ended = health.support(root, projects)
    code, out, _ = run(["git", "ls-files"], cwd=root)
    files = out.splitlines() if code == 0 and out.strip() else []
    if not files:  # no git: walk the folder
        for d, dirs, names in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith(".")]
            files += [rel_path(Path(d, f), root) for f in names]
    files = [f for f in files if not SKIP_DIRS & set(Path(f).parts[:-1])]
    old = (datetime.date.today() - health.CHECKED_ON).days > 365
    tools.append(tool("version-support", ".", "ran", f"{len(rows)} framework version(s); dates as of {health.CHECKED_ON}"
                      + (" (over a year old: update the tool)" if old else ""), len(ended), support=rows))
    found = [finding("version-support", x["rule"], x["severity"], x["title"], x["file"], None, x["detail"], x["fix"], "A06")
             for x in ended]
    quality = health.code_health(root, files)
    tools.append(tool("code-health", ".", "ran", "file size and presence of tests", len(quality)))
    return found + [finding("code-health", x["rule"], x["severity"], x["title"], x["file"], None, x["detail"], x["fix"],
                            category="quality") for x in quality]


def guarded(name, proj, tools, fn, *args):
    """Run one scanner; an unexpected crash becomes a 'failed' row so the other tools still run."""
    try:
        return fn(*args)
    except Exception as e:
        tools.append(tool(name, proj, "failed", f"{type(e).__name__}: {e}"[:200]))
        return []


def scan_wsv(root, proj, stacks, mode, tools, raw):
    npx = shutil.which("npx")
    pdir = root / proj
    if not npx:
        tools.append(tool("web-secure-verification", proj, "skipped", "npx not found - install Node.js 18+"))
        return []
    if not (pdir / "node_modules").is_dir():
        # Installing would run the project's postinstall scripts - the reviewer decides, not this script.
        tools.append(tool("web-secure-verification", proj, "skipped",
                          "node_modules missing - JS code checks skipped; install dependencies and re-run for full coverage. "
                          + ("Dependency CVEs are read from the lockfile by osv-scanner." if node_lockfile(root, proj)
                             else "There is no lockfile, so dependency CVEs are NOT checked.")))
        return []
    skip = {"hydration", "bundle", "rsc-boundary"}  # React quality checks, not security - 75% of results on a big app
    if "next" not in stacks:
        skip |= {"nextjs", "rsc-boundary"}
    if "react" not in stacks:
        skip |= {"hydration"}
    if mode == "deps":
        skip |= {"secrets", "code-security", "nextjs", "rsc-boundary", "hydration", "bundle", "source-maps"}
    out = raw / f"wsv-{re.sub(r'[^a-z0-9]+', '-', proj.lower())}.json"
    cmd = [npx, "-y", "-p", WSV, "web-secure-verify", "scan", "--path", pdir, "--format", "json", "--output", out]
    if skip:
        cmd += ["--skip", ",".join(sorted(skip))]
    _, _, err = run(cmd)
    if not out.exists():
        tools.append(tool("web-secure-verification", proj, "failed", tail(err)))
        return []
    found = norm_wsv(json.loads(out.read_text()), proj)
    tools.append(tool("web-secure-verification", proj, "ran", f"skipped scanners: {', '.join(sorted(skip)) or 'none'}",
                      len(found), skipped_rules=sorted(skip)))
    return found


def scan_bandit(root, proj, changed, tools):
    targets = [root / proj]
    if changed is not None:
        prefix = "" if proj == "." else proj + "/"
        targets = [root / f for f in changed if f.endswith(".py") and f.startswith(prefix)]
        if not targets:
            tools.append(tool("bandit", proj, "skipped", "no changed Python files", na=True))
            return []
    # .claude/ holds this skill's own script once it is copied into the project.
    code, out, err = run([venv_bin("bandit"), "-f", "json", "-q", "-r", *targets, "-x",
                          "*/.venv/*,*/venv/*,*/node_modules/*,*/site-packages/*,*/.git/*,*/migrations/*,"
                          "*/.claude/*,*/.secure-review/*"])
    try:
        found = norm_bandit(json.loads(out), root)
    except ValueError:
        tools.append(tool("bandit", proj, "failed", tail(err)))
        return []
    tools.append(tool("bandit", proj, "ran", "", len(found)))
    return found


def scan_pip_audit(root, proj, tools):
    pdir = root / proj
    reqs = sorted(p.name for p in pdir.glob("requirements*.txt"))
    jobs = [(r, ["-r", pdir / r]) for r in reqs] or (
        [("pyproject.toml", [pdir])] if (pdir / "pyproject.toml").exists() else [])
    if not jobs:
        tools.append(tool("pip-audit", proj, "skipped", "no requirements*.txt or pyproject.toml"))
        return []
    found = []
    for name, args in jobs:
        code, out, err = run([venv_bin("pip-audit"), *args, "-f", "json", "--progress-spinner", "off"])
        try:
            got = norm_pip_audit(json.loads(out), proj, name)
        except ValueError:
            tools.append(tool("pip-audit", f"{proj}/{name}", "failed", tail(err)))
            continue
        tools.append(tool("pip-audit", f"{proj}/{name}", "ran", "", len(got)))
        found += got
    return found


def scan_supply_chain(root, proj, stacks, tools):
    """Deterministic manifest checks the CVE scanners do not make: how dependencies are sourced, not what is known-bad."""
    pdir, found = root / proj, []
    rel = lambda n: (Path(proj) / n).as_posix() if proj != "." else n

    def add(rule, sev, title, file, detail, fix):
        found.append(finding("supply-chain", rule, sev, title, file, None, detail, fix, "A08", "CWE-829"))

    if "node" in stacks and (pdir / "package.json").is_file():
        try:
            pkg = json.loads((pdir / "package.json").read_text(encoding="utf-8"))
        except (ValueError, OSError):
            pkg = {}
        bad = sorted(f"{n}@{v}" for n, v in {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}.items()
                     if isinstance(v, str) and (v in ("*", "latest", "") or re.match(r"(git|https?:|github:|file:)", v)
                                                or re.match(r"[\w.-]+/[\w.-]+(#|$)", v)))
        if bad:
            add("unpinned-or-url-dependency", "medium", "Dependencies from a URL, git repo or unpinned range",
                rel("package.json"), "Resolved at install time to whatever the source serves then: " + ", ".join(bad[:10]),
                "Use a registry version range and commit the lockfile.")
        if not any((pdir / n).is_file() for n in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")):
            add("no-lockfile", "medium", "No lockfile: installs are not reproducible", rel("package.json"),
                "Every install can pull different, unreviewed versions, and the dependency audit has nothing exact to check.",
                "Commit package-lock.json / yarn.lock / pnpm-lock.yaml.")
        nm = pdir / "node_modules"
        if nm.is_dir():  # only packages that actually run code at install time; cheap, one level deep
            hooks = []
            for pj in [*nm.glob("*/package.json"), *nm.glob("@*/*/package.json")]:
                try:
                    sc = json.loads(pj.read_text(encoding="utf-8")).get("scripts", {})
                except (ValueError, OSError):
                    continue
                if isinstance(sc, dict) and sc.keys() & {"preinstall", "install", "postinstall"}:
                    hooks.append(pj.parent.relative_to(nm).as_posix())
            if hooks:
                add("install-scripts", "low", f"{len(hooks)} installed package(s) run code at install time",
                    rel("package.json"), "Install hooks execute on every developer machine and CI run: " + ", ".join(sorted(hooks)[:15]),
                    "Review them; use `npm ci --ignore-scripts` in CI and allow-list the ones that need a build step.")
    for f in sorted(pdir.glob("requirements*.txt")) if "python" in stacks else []:
        lines = [l.split("#")[0].strip() for l in f.read_text(encoding="utf-8", errors="ignore").splitlines()]
        lines = [l for l in lines if l and not l.startswith(("-r", "-c", "--hash"))]
        if any(re.match(r"--(extra-)?index-url", l) for l in lines):
            add("extra-index-url", "high", "Extra package index: dependency-confusion risk", rel(f.name),
                "With --extra-index-url pip takes the highest version from any index, so a public package with a private name wins.",
                "Use a single trusted index, or --index-url only, with pinned hashes.")
        # A bound (>=, <=, ~=, <, >, !=) is a deliberate choice; only a bare name has no version at all.
        loose = [l for l in lines if not l.startswith("-") and not re.search(r"[=<>~!]=?|@\s*\S+://", l)]
        urls = [l for l in lines if re.match(r"(git\+|https?://)", l) or "@ git+" in l or "@ http" in l]
        if loose or urls:
            add("unpinned-or-url-dependency", "medium", "Python dependencies with no version, or from a URL", rel(f.name),
                ", ".join((loose + urls)[:10]), "Give each a version (ideally `==`) or use a lock file (pip-tools, uv, poetry.lock).")
    tools.append(tool("supply-chain", proj, "ran", "manifest, lockfile and install-script checks", len(found)))
    return found


def node_lockfile(root, proj):
    """Nearest npm/yarn/pnpm lockfile at or above the project (workspaces keep one at the root), repo-relative."""
    d = root / proj
    while True:
        for n in NODE_LOCKS:
            if (d / n).is_file():
                return rel_path(d / n, root)
        if d.resolve() == root.resolve():
            return None
        d = d.parent


def scan_osv(root, tools, recursive=True, lockfiles=()):
    try:
        exe = ensure_osv()
    except Exception as e:
        tools.append(tool("osv-scanner", ".", "failed", str(e)))
        return []
    cmd = [exe, "scan", "source", "--format", "json"] + (["-r", root] if recursive else [])
    for lf in lockfiles:
        cmd += ["-L", root / lf]
    code, out, err = run(cmd, timeout=1800)
    try:
        found = norm_osv(json.loads(out), root, set(lockfiles))
    except ValueError:
        no_lock = "no package sources" in (err or "").lower()  # composer.json without composer.lock, etc.
        tools.append(tool("osv-scanner", ".", "skipped" if no_lock else "failed",
                          "no lockfile found (composer.lock / Podfile.lock / pubspec.lock / pom.xml / gradle.lockfile) - generate one and re-run" if no_lock else tail(err)))
        return []
    what = (["Composer, CocoaPods, pub, Maven, Gradle lockfiles"] if recursive else []) + [f"{lf} (node_modules missing)" for lf in lockfiles]
    tools.append(tool("osv-scanner", ".", "ran", "; ".join(what), len(found), lockfiles=list(lockfiles)))
    return found


# Flutter: semgrep has no usable Dart rules, so these are plain line checks. (regex, title, severity, owasp, cwe, fix)
FLUTTER_DART = [
    (r"badCertificateCallback\s*=\s*\([^)]*\)\s*(=>\s*true|\{\s*return\s+true)", "TLS certificate check disabled", "high", "A02", 295,
     "Remove the callback, or pin the expected certificate"),
    (r"['\"]http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|www\.w3\.org|schemas\.)", "Plain http:// URL", "medium", "A02", 319,
     "Use https:// for every remote endpoint"),
    (r"(?i)set(String|StringList)\(\s*['\"][^'\"]*(token|password|secret|jwt|api[_-]?key)", "Secret saved in SharedPreferences", "high", "A02", 922,
     "Use flutter_secure_storage (Keychain / Keystore)"),
    (r"(?i)\bRandom\(.*(token|otp|key|password|secret|nonce|session)|(token|otp|key|password|secret|nonce|session).*\bRandom\(", "Random() used for a security value", "medium", "A02", 338,
     "Use Random.secure()"),
    (r"(Key|IV)\.from(Utf8|Base64|Base16)\(\s*['\"]", "Encryption key or IV hardcoded in Dart", "high", "A02", 321,
     "Load keys from a vault or the backend; they must not ship in the app"),
    (r"AESMode\.ecb", "AES-ECB mode", "high", "A02", 327, "Use AES-GCM"),
    (r"\b(md5|sha1)\.convert\(", "MD5 / SHA-1 used", "medium", "A02", 328, "Use SHA-256 or better; never hash passwords with it"),
    (r"(rawQuery|rawInsert|rawUpdate|rawDelete|execute)\(\s*['\"][^'\"]*\$", "SQL built with string interpolation", "high", "A03", 89,
     "Pass values through the `?` placeholders (whereArgs / arguments)"),
    (r"JavaScriptMode\.unrestricted|javaScriptEnabled\s*:\s*true|addJavaScriptChannel|JavaScriptChannel\(", "WebView runs JavaScript", "low", "A03", 79,
     "Keep JavaScript off unless needed; allow-list the URLs and validate every channel message"),
    (r"(?i)(debugPrint|print|log)\(.*(token|password|secret|authorization|jwt)", "Secret may be written to logs", "medium", "A09", 532,
     "Do not log tokens or credentials"),
]
FLUTTER_NATIVE = [  # (file regex, line/text regex, title, severity, owasp, cwe, fix); the manifest rules skip debug/profile sources
    (r"AndroidManifest\.xml$", r'android:debuggable="true"', "Android app is debuggable", "high", "A05", 489, "Remove android:debuggable from release"),
    (r"AndroidManifest\.xml$", r'android:allowBackup="true"', "Android backup enabled", "medium", "A05", 530, 'Set android:allowBackup="false"'),
    (r"AndroidManifest\.xml$", r'usesCleartextTraffic="true"', "Android allows cleartext HTTP", "high", "A02", 319, "Remove usesCleartextTraffic"),
    (r"network_security_config[^/]*\.xml$", r'cleartextTrafficPermitted="true"', "Network security config allows cleartext HTTP", "high", "A02", 319,
     "Set cleartextTrafficPermitted to false"),
    (r"network_security_config[^/]*\.xml$", r'<certificates\s+src="user"', "App trusts user-installed certificates", "medium", "A02", 295,
     "Remove user CAs from release builds (allow them only in debug-overrides)"),
    (r"Info\.plist$", r"NSAllowsArbitraryLoads</key>\s*<true/>", "iOS App Transport Security disabled", "high", "A02", 319, "Remove NSAllowsArbitraryLoads"),
    (r"build\.gradle(\.kts)?$", r'signingConfig\s*=?\s*signingConfigs\.(getByName\("debug"\)|debug)', "Release build signed with the debug key", "medium", "A05", 321,
     "Create a release keystore and sign with it"),
]


def scan_flutter(root, proj, changed, tools, app=True):
    """app=False: only the Android/iOS config rules, for native and React Native projects (no Dart, no pubspec)."""
    name = "flutter-checks" if app else "native-config-checks"
    pdir, found = root / proj, []
    skip = SKIP_DIRS | SKIP_SCAN_DIRS | {"integration_test", ".dart_tool", "generated", "ephemeral"}
    dart = 0
    handled = False  # FlutterError.onError / runZonedGuarded anywhere
    for dp, dirs, files in os.walk(pdir):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            path = Path(dp, f)
            rel = rel_path(path, root)
            if app and f.endswith(".dart") and not f.endswith((".g.dart", ".freezed.dart")):
                dart += 1
            elif not any(re.search(n[0], f) for n in FLUTTER_NATIVE):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            handled = handled or bool(re.search(r"FlutterError\.onError|PlatformDispatcher\.instance\.onError|runZonedGuarded", text))
            if changed is not None and rel not in changed:
                continue
            if f.endswith(".dart"):
                for n, line in enumerate(text.splitlines(), 1):
                    for rx, title, sev, ow, cwe, fix in FLUTTER_DART:
                        if re.search(rx, line) and not line.lstrip().startswith("//"):
                            found.append(finding(name, title, sev, title, rel, n, line.strip()[:200], fix, ow, cwe))
                continue
            if re.search(r"/(debug|profile)/", "/" + rel):
                continue
            for frx, rx, title, sev, ow, cwe, fix in FLUTTER_NATIVE:
                m = re.search(frx, f) and re.search(rx, text)
                if m:
                    found.append(finding(name, title, sev, title, rel, text[:m.start()].count("\n") + 1,
                                         m.group(0)[:200], fix, ow, cwe))
    if app and dart and not handled and changed is None:
        found.append(finding(name, "No global error handler", "low", "No global error handler (FlutterError.onError / runZonedGuarded)",
                             rel_path(pdir / "pubspec.yaml", root), None, "Uncaught errors may show raw errors or crash the app",
                             "Add FlutterError.onError and PlatformDispatcher.instance.onError; show a generic message", "A05", 209))
    if app and not (pdir / "pubspec.lock").is_file():
        found.append(finding(name, "No pubspec.lock", "low", "pubspec.lock is missing: dependency versions are not pinned",
                             rel_path(pdir / "pubspec.yaml", root), None, "Dependencies cannot be audited or reproduced", "Run `flutter pub get` and commit pubspec.lock", "A06"))
    tools.append(tool(name, proj, "ran", f"{dart} Dart files + Android/iOS config" if app else "Android/iOS config", len(found)))
    return found


def mobile_category(f):
    """OWASP Mobile Top 10 id for a finding: explicit (AI review) > CWE > any library finding is M2."""
    if f.get("mobile") in MOBILE:
        return f["mobile"]
    m = re.search(r"\d+", str(f.get("cwe") or ""))
    return CWE_MOBILE.get(int(m.group())) if m and int(m.group()) in CWE_MOBILE else ("M2" if f.get("owasp") == "A06" else None)


def mobile_roots(projects):
    """Top-most project paths with a mobile stack (a Flutter or React Native app already contains its ios/ and android/)."""
    paths = sorted((p["path"] for p in projects if MOBILE_STACKS & set(p["stacks"])), key=len)
    return [d for n, d in enumerate(paths) if not any(o == "." or d.startswith(o + "/") for o in paths[:n])]


def scan_resilience(root, proj, changed, tools):
    """M7: report an app that has no root / jailbreak / tamper check at all. Whole-project absence, so not run on a diff."""
    name = "mobile-resilience"
    pdir, seen = root / proj, 0
    skip = SKIP_DIRS | {".dart_tool", "generated", "ephemeral"}
    for dp, dirs, files in os.walk(pdir):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            path = Path(dp, f)
            if not f.endswith(RESILIENCE_EXT) and f != "Podfile":
                continue
            try:
                if path.stat().st_size > 2_000_000:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            seen += 1
            if RESILIENCE_RX.search(text):
                tools.append(tool(name, proj, "ran", "root / jailbreak detection found", 0))
                return []
    tools.append(tool(name, proj, "ran", f"{seen} files read, no root / jailbreak detection", 1))
    return [finding(name, "no-root-jailbreak-detection", "low", "No root / jailbreak detection found", rel_path(pdir, root) if proj != "." else None, None,
                    "No jailbreak, root or tamper check (e.g. RootBeer, Play Integrity, jail-monkey, freeRASP, IOSSecuritySuite) was found in the app code.",
                    "For apps handling payments, health or identity data: detect rooted / jailbroken devices and tampering, and limit what the app does there. "
                    "Treat it as one layer, never as the only protection; low-risk apps may accept this.", "A05", 693)]


# ---- IaC / container config checks (Dockerfile, docker-compose, Terraform) --------------------------------
# Pattern checks against the whole file text, same approach as FLUTTER_NATIVE above - not a YAML/HCL parser,
# so unusual formatting can be missed. Deterministic misconfiguration checks (privileged containers, open
# security groups, public storage, root containers), without needing a vulnerability database or any new dependency.
# Matches Dockerfile, dockerfile, Containerfile (Podman/Buildah), and the common prefix/suffix variants
# (api.Dockerfile, Dockerfile.prod, worker.Containerfile.dev) - not only the bare default name.
DOCKERFILE_RX = re.compile(r"(^|/)([\w.-]+\.)?(Dockerfile|Containerfile)(\.[\w.-]+)?$", re.I)
COMPOSE_RX = re.compile(r"(^|/)(docker-)?compose(\.[\w.-]+)?\.ya?ml$", re.I)
# A compose file can point `dockerfile:` at a build file with any name; caught separately, not by DOCKERFILE_RX.
COMPOSE_DOCKERFILE_REF = re.compile(r"(?m)^\s*dockerfile:\s*[\"']?([^\s\"'#]+)")

DOCKERFILE_LINE = [  # (regex, title, severity, owasp, cwe, fix)
    (r"^\s*FROM\s+\S+:latest\b", "Base image pinned to the `latest` tag", "low", "A06", 1104,
     "Pin the base image to a specific version or digest so builds are reproducible and auditable."),
    (r"^\s*ADD\s+https?://", "ADD fetches a remote URL directly into the image", "medium", "A08", 494,
     "Use COPY for local files; if a remote artifact is required, download it and verify a checksum first."),
]

COMPOSE_RULES = [  # (regex, title, severity, owasp, cwe, fix)
    (r"(?m)^\s*privileged:\s*true\b", "Container runs in privileged mode", "critical", "A05", 250,
     "Remove `privileged: true`; grant only the specific Linux capabilities the container needs."),
    (r"(cap_add):\s*\n(\s*-\s*\S+\s*\n)*\s*-\s*[\"']?(ALL|SYS_ADMIN|NET_ADMIN)[\"']?",
     "Container adds a dangerous Linux capability", "high", "A05", 250,
     "Drop ALL capabilities by default and add back only the specific ones the container needs."),
    (r"(?m)^\s*image:\s*[\"']?\S+:latest[\"']?\s*$", "Container image pinned to the `latest` tag", "low", "A06", 1104,
     "Pin the image to a specific version or digest."),
]

TERRAFORM_RULES = [  # (regex, title, severity, owasp, cwe, fix)
    (r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"', "Security group rule open to the entire internet (0.0.0.0/0)",
     "high", "A05", 284, "Restrict the CIDR block to the specific ranges that need access."),
    (r'acl\s*=\s*"public-read(-write)?"', "Storage bucket ACL allows public access", "critical", "A05", 284,
     "Remove the public ACL; use a private ACL and share access via signed URLs or IAM."),
    (r"publicly_accessible\s*=\s*true", "Database instance is publicly accessible", "high", "A05", 284,
     "Set `publicly_accessible = false` and reach the database through a VPC, bastion or VPN."),
    (r"(storage_encrypted|encrypted)\s*=\s*false", "Storage is not encrypted at rest", "medium", "A02", 311,
     "Set the encryption flag to true (and a KMS key if required)."),
    (r'\b(access_key|secret_key)\s*=\s*"[^"$][^"]*"', "Cloud provider credentials hardcoded in Terraform",
     "critical", "A07", 798,
     "Remove the literal credential; use environment variables, a shared credentials file, or short-lived IAM roles."),
]


def dockerfile_runs_as_root(text):
    """The last USER instruction decides; none at all, or switched back to root, means the container runs as root."""
    users = re.findall(r"(?im)^\s*USER\s+(\S+)", text)
    return not users or users[-1].strip("\"'").lower() in ("root", "0")


def scan_dockerfile_rules(text, rel, found):
    """The checks shared by every Dockerfile, however the file ended up in scope (by name or by a compose reference)."""
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for rx, title, sev, ow, cwe, fix in DOCKERFILE_LINE:
            if re.search(rx, line):
                found.append(finding("iac-checks", title, sev, title, rel, n, line.strip()[:200], fix, ow, cwe))
    if dockerfile_runs_as_root(text):
        found.append(finding("iac-checks", "no-non-root-user", "medium", "No USER instruction: the container likely runs as root",
                             rel, None, "No instruction switching to a non-root user was found in the Dockerfile.",
                             "Create a non-root user and switch to it with a USER instruction before the final CMD/ENTRYPOINT.",
                             "A05", 250))


def scan_iac(root, changed, tools):
    name = "iac-checks"
    root = Path(root)
    found, seen = [], {"dockerfile": 0, "compose": 0, "terraform": 0}
    skip = SKIP_DIRS | SKIP_SCAN_DIRS
    dockerfile_seen, compose_refs = set(), set()
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            is_dockerfile, is_compose = DOCKERFILE_RX.search(f), COMPOSE_RX.search(f)
            is_tf = f.endswith(".tf")
            if not (is_dockerfile or is_compose or is_tf):
                continue
            path = Path(dp, f)
            rel = rel_path(path, root)
            if changed is not None and rel not in changed:
                continue
            try:
                if path.stat().st_size > 1_000_000:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if is_dockerfile:
                seen["dockerfile"] += 1
                dockerfile_seen.add(rel)
                scan_dockerfile_rules(text, rel, found)
            elif is_compose:
                seen["compose"] += 1
                for rx, title, sev, ow, cwe, fix in COMPOSE_RULES:
                    for m in re.finditer(rx, text):
                        found.append(finding(name, title, sev, title, rel, text[:m.start()].count("\n") + 1,
                                             m.group(0).strip()[:200], fix, ow, cwe))
                # `dockerfile: web.docker` points at a build file that may not match any naming pattern above
                compose_refs |= {rel_path((path.parent / m.group(1)).resolve(), root)
                                 for m in COMPOSE_DOCKERFILE_REF.finditer(text)}
            elif is_tf:
                seen["terraform"] += 1
                for rx, title, sev, ow, cwe, fix in TERRAFORM_RULES:
                    for m in re.finditer(rx, text):
                        found.append(finding(name, title, sev, title, rel, text[:m.start()].count("\n") + 1,
                                             m.group(0).strip()[:200], fix, ow, cwe))
    for rel in sorted(compose_refs - dockerfile_seen):
        if changed is not None and rel not in changed:
            continue
        path = root / rel
        try:
            if not path.is_file() or path.stat().st_size > 1_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        seen["dockerfile"] += 1
        scan_dockerfile_rules(text, rel, found)
    if not any(seen.values()):
        tools.append(tool(name, ".", "skipped", "no Dockerfile, docker-compose or Terraform file found", na=True))
        return []
    tools.append(tool(name, ".", "ran",
                      f"{seen['dockerfile']} Dockerfile(s), {seen['compose']} docker-compose file(s), {seen['terraform']} Terraform file(s)",
                      len(found)))
    return found


def scan_semgrep(root, stacks, changed, tools):
    # Only registry packs verified to exist: an unknown pack fails the whole semgrep run.
    packs = {"python": "p/python", "django": "p/django", "flask": "p/flask", "react": "p/react",
             "next": "p/nextjs", "node": "p/nodejs", "node-api": "p/expressjs", "docker": "p/dockerfile",
             "php": "p/php", "ios": "p/swift", "jvm": "p/java p/kotlin p/findsecbugs", "android": "p/java p/kotlin"}
    configs = ["p/owasp-top-ten", *sorted({c for s in stacks if s in packs for c in packs[s].split()})]
    targets = ["."]
    if changed is not None:
        targets = sorted(changed)
        if not targets:
            tools.append(tool("semgrep", ".", "skipped", "no changed files", na=True))
            return []
    cmd = [venv_bin("semgrep"), "scan", "--json", "--quiet", "--metrics=off", "--timeout", "20",
           "--exclude", ".claude", "--exclude", ".secure-review"]
    for d in sorted(SKIP_DIRS | SKIP_SCAN_DIRS) + ["*.md"]:
        cmd += ["--exclude", d]
    for c in configs:
        cmd += ["--config", c]
    # shortcut: one semgrep call with every changed file as an argument; batch it if a diff ever hits ARG_MAX.
    code, out, err = run(cmd + targets, cwd=root, timeout=3600)
    try:
        data = json.loads(out)
    except ValueError:
        tools.append(tool("semgrep", ".", "failed", tail(err)))
        return []
    found = norm_semgrep(data)
    tools.append(tool("semgrep", ".", "ran", f"rulesets: {', '.join(configs)}", len(found)))
    return found


def scan_gitleaks(root, mode, changed, is_git, tools, raw, base=None):
    try:
        exe = ensure_gitleaks()
    except Exception as e:
        tools.append(tool("gitleaks", ".", "failed", str(e)))
        return []
    out = raw / "gitleaks.json"
    args = lambda o: ["--redact", "--no-banner", "--report-format", "json", "--report-path", o, "--exit-code", "0"]

    def scan(cmd, report):
        run(cmd, timeout=3600)
        return json.loads(report.read_text() or "[]") if report.exists() else None

    found, notes = [], []
    if changed is None:
        cmd, note = ([exe, "git", root, *args(out)], "full git history") if is_git else \
                    ([exe, "dir", root, *args(out)], "working tree (not a git repo)")
        data = scan(cmd, out)
        if data is None:
            tools.append(tool("gitleaks", ".", "failed", "no report written"))
            return []
        found, notes = norm_gitleaks(data, root), [note]
    else:
        if changed:
            # Copy only changed files so the scan covers uncommitted work without walking the whole tree.
            src = Path(tempfile.mkdtemp(dir=raw))
            for f in changed:
                (src / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / f, src / f)
            data = scan([exe, "dir", src, *args(out)], out)
            found += norm_gitleaks(data or [], src)
            shutil.rmtree(src, ignore_errors=True)
            notes.append("changed files incl. uncommitted")
        if is_git and base:  # a key committed then deleted on this branch is still live
            hist = raw / "gitleaks-branch.json"
            data = scan([exe, "git", root, *args(hist), "--log-opts", f"{base}..HEAD"], hist)
            found += norm_gitleaks(data or [], root)
            notes.append("commits since base")
        if not notes:
            tools.append(tool("gitleaks", ".", "skipped", "no changed files"))
            return []
    tools.append(tool("gitleaks", ".", "ran", " + ".join(notes), len(found)))
    return found


def cmd_scan(a):
    root = Path(a.root).resolve()
    out = Path(a.out).resolve() if a.out else root / ".secure-review" / datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    is_git = run(["git", "rev-parse", "-q", "--verify", "HEAD"], cwd=root)[0] == 0  # no commits = plain folder
    if is_git and out.is_relative_to(root):  # reports kept elsewhere: nothing to hide, the project is not touched
        exclude_output(root)
    mode, base, changed, notes = a.mode, a.base, None, []
    if a.changed_from:  # caller decided what changed (e.g. a folder without git history)
        mode = "diff"
        changed = {l.strip() for l in Path(a.changed_from).read_text().splitlines()
                   if l.strip() and (root / l.strip()).is_file()}
    elif mode == "diff":
        base = base or (default_base(root) if is_git else None)
        if base:
            changed = changed_files(root, base)
        else:
            mode = "full"
            notes.append("no git base branch found - ran a full scan instead of diff")
    projects = detect(root)
    stacks = set().union(*(p["stacks"] for p in projects)) if projects else set()
    if not stacks:
        notes.append("no known stack detected - " + ("no dependency manifest found" if mode == "deps" else
                     "ran only the language-agnostic tools (semgrep OWASP rules, gitleaks)"))
    tools, found = [], []
    want = {"sast", "sca", "secrets"} if a.types is None else set(filter(None, a.types.split(",")))

    def py_ready():
        try:
            return ensure_py_tools(tools)
        except Exception as e:
            tools.append(tool("python-tools", ".", "failed", f"{type(e).__name__}: {e}"[:200]))
            return False

    for p in projects:
        if {"node", "python"} & set(p["stacks"]) and "sca" in want:
            found += guarded("supply-chain", p["path"], tools, scan_supply_chain, root, p["path"], set(p["stacks"]), tools)
        if "node" in p["stacks"] and want & {"sast", "sca"}:
            found += guarded("web-secure-verification", p["path"], tools, scan_wsv, root, p["path"],
                             set(p["stacks"]), mode, tools, raw)
        if "python" in p["stacks"] and want & {"sast", "sca"} and py_ready():
            if mode != "deps" and "sast" in want:
                found += guarded("bandit", p["path"], tools, scan_bandit, root, p["path"], changed, tools)
            if "sca" in want:
                found += guarded("pip-audit", p["path"], tools, scan_pip_audit, root, p["path"], tools)
    flutter_dirs = [p["path"] for p in projects if "flutter" in p["stacks"]]
    for p in projects:
        if "sast" not in want or mode == "deps":
            continue
        if "flutter" in p["stacks"]:
            found += guarded("flutter-checks", p["path"], tools, scan_flutter, root, p["path"], changed, tools)
        elif {"android", "ios"} & set(p["stacks"]) and not any(  # a Flutter project's android/ and ios/ are already walked
                d == "." or p["path"] == d or p["path"].startswith(d + "/") for d in flutter_dirs):
            found += guarded("native-config-checks", p["path"], tools, scan_flutter, root, p["path"], changed, tools, False)
    if "sast" in want and mode != "deps" and changed is None:
        for d in mobile_roots(projects):
            found += guarded("mobile-resilience", d, tools, scan_resilience, root, d, changed, tools)
    if want & {"sast", "sca"} and mode != "deps":
        found += guarded("version-support", ".", tools, scan_health, root, projects, tools)
    npm_locks = sorted({lf for p in projects if "node" in p["stacks"] and not (root / p["path"] / "node_modules").is_dir()
                        for lf in [node_lockfile(root, p["path"])] if lf})
    if (stacks & OSV_STACKS or npm_locks) and "sca" in want:
        found += guarded("osv-scanner", ".", tools, scan_osv, root, tools, bool(stacks & OSV_STACKS), npm_locks)
    if "sca" in want:
        for p in projects:
            if "node" in p["stacks"] and not (root / p["path"] / "node_modules").is_dir() and not node_lockfile(root, p["path"]):
                tools.append(tool("osv-scanner", p["path"], "skipped",
                                  "no lockfile and no node_modules - known CVEs in JS dependencies were NOT checked"))
    if mode != "deps":
        if "sast" in want and py_ready():
            found += guarded("semgrep", ".", tools, scan_semgrep, root, stacks, changed, tools)
        if "sast" in want:
            found += guarded("iac-checks", ".", tools, scan_iac, root, changed, tools)
        if "secrets" in want:
            found += guarded("gitleaks", ".", tools, scan_gitleaks, root, mode, changed, is_git, tools, raw, base)
    found = [f for f in found if not re.match(r"(.*/)?\.(claude|secure-review)/", f.get("file") or "")]
    if is_git:
        committed = lambda f: f.get("source") == "gitleaks" and "Committed in" in f.get("detail", "")
        ignored = git_ignored(root, {f["file"] for f in found if f.get("file") and not committed(f)})
        if ignored:  # a secret found in a commit stays: ignoring the file now does not remove it from history
            found = [f for f in found if f.get("file") not in ignored or committed(f)]
            notes.append(f"dropped findings in {len(ignored)} git-ignored file(s) (build output, local files)")
    built = [f for f in found if f.get("file") and f.get("detail", "").find("Committed in") < 0
             and (SKIP_DIRS & set(Path(f["file"]).parts[:-1]) or BUNDLED_NAME.search(f["file"]))]
    if built:  # build/chunk output is generated; the source it came from is what gets scanned
        found = [f for f in found if f not in built]
        notes.append(f"dropped {len(built)} finding(s) in build/chunk output")
    skipped = [f for f in found if f.get("file") and "Committed in" not in f.get("detail", "") and (
        f["file"].lower().endswith(".md") or SKIP_SCAN_DIRS & set(Path(f["file"]).parts[:-1]))]
    if skipped:  # migrations, tests, helper scripts and docs are not the deployed application
        found = [f for f in found if f not in skipped]
        notes.append(f"dropped {len(skipped)} finding(s) in alembic/tests/scripts/.md files")
    seen, unique = set(), []
    for f in sorted(found, key=lambda f: SEVERITIES.index(f["severity"])):  # same issue twice: keep the worst
        k = (f.get("file"), f.get("line"), f["title"], f.get("detail"))
        if k not in seen:
            seen.add(k)
            unique.append(f)
    if len(unique) < len(found):
        notes.append(f"removed {len(found) - len(unique)} duplicate finding(s)")
    found = unique
    in_tests = [f for f in found if f.get("file") and TEST_PATH.search(f["file"]) and is_secret_finding(f)]
    if in_tests:  # test keys and fixtures are not live credentials; the real ones are never in a test folder
        found = [f for f in found if f not in in_tests]
        notes.append(f"dropped {len(in_tests)} secret finding(s) in test/fixture files")
    out_of_scope = 0
    if changed is not None:
        deps_changed = any(MANIFESTS.search(f) for f in changed)
        kept = [f for f in found if in_scope(f, changed, deps_changed)]
        out_of_scope, found = len(found) - len(kept), kept
    found.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["file"] or "", f["line"] or 0))
    for n, f in enumerate(found, 1):
        f["id"] = f"F{n:03d}"
    branch = a.branch_name or (run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root)[1].strip() if is_git else "")
    commit = run(["git", "rev-parse", "--short", "HEAD"], cwd=root)[1].strip() if is_git else ""
    meta = {"project": root.name, "root": str(root), "branch": branch, "commit": commit, "date": datetime.datetime.now().isoformat(timespec="minutes"),
            "mode": mode, "base": base,
            "options": {"mode": a.mode, "base": a.base or ("auto" if mode == "diff" and base else None),
                        "types": "sast, sca, secrets (default)" if a.types is None else (a.types or "none"),
                        "changed_from": bool(a.changed_from)},
            "changedFiles": sorted(changed) if changed is not None else None,
            "projects": projects, "stacks": sorted(stacks), "outOfScope": out_of_scope, "notes": notes}
    (out / "scan.json").write_text(json.dumps({"meta": meta, "tools": tools, "findings": found}, indent=1))
    counts = {s: sum(f["severity"] == s for f in found) for s in SEVERITIES}
    print(f"out: {out}\nmode: {mode}  base: {base}  stacks: {', '.join(sorted(stacks)) or 'none detected'}")
    if changed is not None:
        print(f"changed files: {len(changed)}  findings outside the diff (not shown): {out_of_scope}")
    for t in tools:
        print(f"  {t['status']:<8} {t['tool']:<24} {t['project']:<20} {t['count']:>4}  {t['note'][:90]}")
    print("findings: " + "  ".join(f"{s} {c}" for s, c in counts.items()))
    for n in notes:
        print(f"note: {n}")


# ---- report ---------------------------------------------------------------

# Wording and detail a verdict may add to a finding (the report shows each one when present).
REVIEW_FIELDS = ("title", "fix", "trace", "exploit", "who", "effort", "confidence", "risk_type", "why", "verify",
                 "before", "after", "others", "topic", "owasp2025", "api", "llm")


STATUSES = ("confirmed", "suspicion", "false-positive", "unverified")
# Fields that must be one plain value; a model may answer with a list or a number
_SCALARS = ("rule", "title", "file", "detail", "fix", "owasp", "owasp2025", "api", "llm", "mobile", "cwe", "effort",
            "topic", "who", "category", "note", "trace", "exploit")


def status_word(value):
    """One of STATUSES. A word this tool does not know is "unverified", which --fail-on still counts."""
    word = re.sub(r"[\s_]+", "-", str(value or "").strip().lower())
    word = {"true-positive": "confirmed", "confirm": "confirmed", "false": "false-positive", "fp": "false-positive",
            "suspected": "suspicion", "suspicious": "suspicion"}.get(word, word)
    return word if word in STATUSES else "unverified"


_SEVERITY_IN_TEXT = (("critical", r"critical|severe|blocker"), ("high", r"high"), ("medium", r"medium|moderate"),
                     ("low", r"\blow\b"), ("info", r"\binfo"))  # worst first: "critical/high" is critical


def known_severity(value):
    """The severity named anywhere in a model's words, or None."""
    text = str(value or "").lower()
    return next((word for word, rx in _SEVERITY_IN_TEXT if re.search(rx, text)), None)


def severity_word(value, default="medium", unknown="high"):
    """`default` when nothing was said; `unknown` for a word this tool does not know, so it is never played down."""
    return known_severity(value) or (unknown if value else default)


_TEXT_FIELDS = ("title", "detail", "fix", "note")


def plain(value):
    """The record with every _SCALARS field as text or None."""
    out = dict(value)
    for k in _SCALARS:
        if k in out and out[k] is not None:
            v = out[k][0] if isinstance(out[k], list) and out[k] else out[k]
            out[k] = v if isinstance(v, str) else str(v) if isinstance(v, (int, float)) else None
        if k in _TEXT_FIELDS and k in out and out[k] is None:
            out[k] = ""
    return out


def tidy(review):
    """A model's review with every part in the shape the rest of the tool expects. Unknown keys are kept."""
    if not isinstance(review, dict):
        return {}
    out = dict(review)
    items = lambda k: out[k] if isinstance(out.get(k), list) else []
    if "added" in out:
        out["added"] = [plain(x) for x in items("added") if isinstance(x, dict)]
        for a in out["added"]:
            if "id" in a:
                a["id"] = str(a["id"][0] if isinstance(a["id"], list) and a["id"] else a["id"])
    for k in ("verdicts", "rules"):
        if k in out:
            got = out[k] if isinstance(out[k], dict) else {}
            out[k] = {i: plain(v) for i, v in got.items() if isinstance(v, dict)}
    if "routes" in out:
        out["routes"] = [{k: v if isinstance(v, (str, int, type(None))) else str(v) for k, v in r.items()}
                         for r in items("routes") if isinstance(r, dict)]
    if "reviewed" in out:
        out["reviewed"] = [f for f in items("reviewed") if isinstance(f, str)]
    if "summary" in out and not isinstance(out["summary"], dict):
        out["summary"] = {"executive": out["summary"]} if isinstance(out["summary"], str) else {}
    for k in ("strengths", "context", "chains", "manual_checks", "roadmap", "top_risks", "legal"):
        if k in out:
            out[k] = items(k)
    return out


def merge(scan, review):
    review = tidy(review)
    obj = lambda v: v if isinstance(v, dict) else {}
    verdicts, rules = obj(review.get("verdicts")), obj(review.get("rules"))
    findings = []
    rows = review.get("added") if isinstance(review.get("added"), list) else []
    added = [{"id": f"A{n:03d}", "status": "confirmed", **finding("ai", "", "medium", ""), **x,
              "severity": severity_word(x.get("severity"))} for n, x in enumerate(rows, 1)]
    for f in added:  # the model may write the line as "12" or "12-20"
        n = re.match(r"\s*(\d+)", str(f.get("line") or ""))
        f["line"] = int(n[1]) if n else None
    for f in scan["findings"] + added:
        v = plain(obj(verdicts.get(f.get("id")) or rules.get(f"{f['source']}:{f['rule']}")))
        f = {**f, "status": status_word(v.get("status") or f.get("status")), "note": v.get("note") or f.get("note") or ""}
        now = severity_word(f.get("severity"))
        f["severity"] = severity_word(v.get("severity"), now, now)  # "unchanged" and the like change nothing
        f["title"] = f.get("title") or "Untitled finding"
        f["category"], f["rule"] = f.get("category") or "security", f.get("rule") or ""
        f.update(plain({k: v[k] for k in REVIEW_FIELDS if v.get(k)}))  # readable wording for raw scanner output
        findings.append(f)
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f.get("file") or "", f.get("line") or 0))
    return findings


SERVER_STACKS = {"node-api", "next", "nuxt", "django", "flask", "fastapi", "php", "jvm"}  # stacks that expose routes


# AI review areas (scan.py --focus), with the names the report shows.
FOCUS_AREAS = {"authn": "Authentication", "authz": "Authorization", "data": "Data security", "endpoint": "Endpoints",
               "confidentiality": "Confidentiality", "keys": "Key management"}
_ALL = set(FOCUS_AREAS)
# Category -> (AI areas that must all be reviewed, scanners that check it on their own). An empty first set means
# the AI review does not check it (known CVEs); an empty second set means scanners cannot.
COVERAGE = {
    # web rows are OWASP Top 10:2025 ids (standards.py), M rows are Mobile Top 10
    "A01": ({"authz", "endpoint"}, set()), "A02": ({"keys"}, {"semgrep", "iac-checks"}),
    "A03": (set(), {"osv-scanner", "pip-audit", "web-secure-verification"}), "A04": ({"keys"}, {"semgrep"}),
    "A05": ({"data"}, {"semgrep"}), "A06": (_ALL, set()), "A07": ({"authn"}, set()), "A08": (_ALL, set()),
    "A09": ({"confidentiality"}, set()), "A10": (_ALL, set()),
    "M1": ({"authn", "keys"}, set()), "M2": (set(), {"osv-scanner", "pip-audit", "web-secure-verification"}),
    "M3": ({"authn", "authz"}, set()), "M4": ({"data"}, set()),
    "M5": ({"endpoint", "data"}, {"flutter-checks", "native-config-checks"}), "M6": ({"confidentiality"}, set()),
    "M7": (set(), {"mobile-resilience"}), "M8": ({"keys"}, {"flutter-checks", "native-config-checks"}),
    "M9": ({"data"}, {"flutter-checks"}), "M10": ({"keys"}, {"flutter-checks"}),
}


def ai_run(meta, review):
    """What the AI review covered: (areas, source files left unread). Without a record (the /secure-review skill,
    older scans) a review that exists counts as all areas."""
    if not review:
        return set(), 0
    ai = meta.get("ai") or {}
    return set(ai.get("focus") or _ALL), ai.get("unread") or 0


def check_state(cat, meta, tools, review):
    """(state, reason) for a category with no finding: "PASS", "PARTLY CHECKED" or "NOT CHECKED". Only what ran in
    this scan counts, so a category that nobody looked at never reads as a pass."""
    areas, scanners = COVERAGE[cat]
    focus, unread = ai_run(meta, review)
    rows = [t for t in tools if t["tool"] in scanners and not t.get("na")]
    ran = [t for t in rows if t["status"] == "ran"]
    missed = sorted({t["tool"] for t in rows if t["status"] != "ran"})
    gaps = []
    if areas & focus:
        if areas - focus:
            gaps.append("the AI review did not cover " + ", ".join(FOCUS_AREAS[a] for a in FOCUS_AREAS if a in areas - focus))
        if unread:
            gaps.append(f"{unread} source file(s) were not read")
        if meta.get("tooBig"):
            gaps.append(f"{len(meta['tooBig'])} source file(s) were too large to read")
        if cat in ("A01", "M3") and no_route_list(meta, review):
            gaps.append("there is no list of routes and their login checks")
        if not gaps:
            return "PASS", "Checked, nothing found. This is not proof that the area is secure."
    elif ran and not missed:
        return "PASS", "Checked by automated rules only, nothing found. This is not proof that the area is secure."
    if missed:
        gaps.append(", ".join(missed) + " did not run")
    if areas & focus or ran:
        return "PARTLY CHECKED", "Nothing found, but " + "; ".join(gaps) + "."
    if missed:
        return "NOT CHECKED", "; ".join(gaps) + "."
    return "NOT CHECKED", ("Only the AI review can check this, and it did not cover this area in this run." if not scanners
                           else "The checks for this area were not part of this run.")


def no_route_list(meta, review):
    return bool(meta["mode"] != "deps" and SERVER_STACKS & set(meta["stacks"]) and not review.get("routes"))


def too_big_note(meta):
    big = meta.get("tooBig") or []
    if not big:
        return []
    return [f"{len(big)} source file(s) of 200 KB or more were not read by the AI review: {', '.join(big[:10])}"
            f"{' ...' if len(big) > 10 else ''}. Check them by hand."]


def limited_review(meta, review):
    """Plain-English list of what the AI review was told to leave out or did not reach; empty for a complete one."""
    if not review:
        return []
    focus, unread = ai_run(meta, review)
    out = []
    if _ALL - focus:
        out.append("The AI review covered only: " + ", ".join(FOCUS_AREAS[a] for a in FOCUS_AREAS if a in focus)
                   + ". Not reviewed: " + ", ".join(FOCUS_AREAS[a] for a in FOCUS_AREAS if a not in focus) + ".")
    if unread:
        why = f" Reason: {review['unread_why']}" if review.get("unread_why") else ""
        out.append(f"The AI review did not read {unread} source file(s).{why} The next scan reads them first.")
    return out + too_big_note(meta)


def coverage_gaps(meta, review):
    """Why a clean-looking report must not be read as 'secure': what the review did not cover."""
    if not review:
        return ["AI code review did not run, so this report is automated rules only. Access control, IDOR, CSRF, session and SSRF "
                "flaws were not reviewed, and scanners miss most of them. Do not read the absence of findings as 'secure'.",
                *too_big_note(meta)]
    gaps = limited_review(meta, review)
    if no_route_list(meta, review):
        gaps.append("The review gave no route inventory for a project that serves routes, so which endpoints lack authentication "
                "or ownership checks was not established. Treat access control as unreviewed.")
    return gaps


RATINGS = (("critical", "Critical"), ("high", "High"), ("medium", "Moderate"), ("low", "Low"))


def rating(shown, reviewed=True):
    """Overall risk: the worst confirmed security problem. A Critical or High compliance problem raises it too."""
    for sev, label in RATINGS:
        if any(f["severity"] == sev and f["status"] == "confirmed"
               and (f.get("category", "security") == "security"
                    or (f.get("category") == "compliance" and sev in ("critical", "high"))) for f in shown):
            return label
    return "No confirmed issues" if reviewed else "Not assessed"


def compliance_rating(shown, gaps, assessed):
    """Worst confirmed compliance finding, else what the compliance checks saw. Never says "compliant"."""
    rows = [f for f in shown if f.get("category") == "compliance" and f["status"] != "false-positive"]
    for sev, label in RATINGS:
        if any(f["severity"] == sev and f["status"] == "confirmed" for f in rows):
            return label
    if gaps:
        return f"{gaps} gap(s)"
    if rows:
        return "Needs checking"
    return "No gaps seen in code" if assessed else "Not assessed"


def logo_uri():
    f = Path(__file__).resolve().parent.parent / "assets" / "logo.png"
    return "data:image/png;base64," + base64.b64encode(f.read_bytes()).decode() if f.is_file() else ""


def scan_options(meta):
    o = meta.get("options") or {}
    if not o:
        return f"mode: {meta['mode']}"
    parts = [f"mode: {meta['mode']}" + (" (forced by --changed-from)" if o.get("changed_from") and o.get("mode") != "diff" else "")]
    if meta["mode"] == "diff":
        parts.append(f"base: {meta.get('base') or 'none found'}" + (" (auto-picked)" if o.get("base") == "auto" else " (--base)"))
    parts.append(f"checks: {o.get('types')}")
    if o.get("changed_from"):
        parts.append("changed files given by caller")
    return "; ".join(parts)


def render(scan, review, findings, fixed=None, scan_number=1):
    """The client report (layout in report_html.py, kept next to this file). `fixed` and `scan_number`
    come from history.reconcile()/snapshot() in cmd_report when --history was given; omitted, the report
    looks exactly as before (fresh numbering, Audit ID -01, no Fixed-since-last-scan section)."""
    import report_html
    return report_html.render(sys.modules[__name__], scan, review, findings, fixed, scan_number)


# Matched against rule ids only: titles like "token stored in localStorage" are not about a literal secret.
# Words that name a secret rather than being one. Redacting them blanks ordinary report text
# ("Possible hardcoded [redacted]"), and a value that is just the word "password" gives nothing away.
GENERIC_WORDS = {"password", "passwd", "pass", "secret", "token", "key", "apikey", "api_key", "username",
                 "credential", "credentials", "changeme", "example", "placeholder",
                 # role and account names: quoted beside a password, and hiding them would garble the whole report
                 "admin", "administrator", "user", "guest"}
SECRET_HINT = re.compile(r"secret|password|passwd|credential|api.?key|private.?key|hard.?code|B10[567]", re.I)


# A media type or an encoding name on the same line is text of the code, not a secret
_FORMAT_WORD = re.compile(r"(?i)^(?:(?:application|text|image|audio|video|font|multipart)/[\w.+\-]+|utf-?8|ascii|bearer|basic)$")


def not_in_names(secrets, names):
    """Drop values that are part of a project or branch name: it is printed anyway, and blanking it breaks links."""
    return {s for s in secrets if not any(s.lower() in str(n).lower() for n in names if n)}


def secret_literals(root, findings):
    """String literals on lines flagged as secrets, so no report text can repeat them."""
    values = set()
    for f in findings:
        if not (f.get("file") and f.get("line")) or not (
                f["source"] == "gitleaks" or SECRET_HINT.search(f.get("rule") or "")):
            continue
        try:
            line = (Path(root) / f["file"]).read_text(encoding="utf-8", errors="ignore").splitlines()[f["line"] - 1]
        except (OSError, IndexError):
            continue
        # Keys are names, not values: $_POST['password'], 'password' => ..., {"token": ...}. Skip them, and
        # routes, paths and prose, so the report stays readable.
        line = re.sub(r"""\[\s*["'][^"']*["']\s*\]|["'][^"']*["']\s*(?:=>|:(?!:))""", "", line)
        values |= {v for v in re.findall(r"""["'`]([^"'`\s]{3,})["'`]""", line)
                   if not v.startswith(("/", ".", "http")) and v.lower() not in GENERIC_WORDS and not _FORMAT_WORD.match(v)}
    return values


def secret_literals_for(line):
    """secret_literals for one source line (used by the self-test)."""
    with tempfile.TemporaryDirectory() as t:
        Path(t, "a.py").write_text(line + "\n")
        return secret_literals(t, [{**finding("bandit", "B105", "low", "x"), "file": "a.py", "line": 1}])


# Secrets in code samples, also on lines that no scanner flagged (a sample shows the lines around a finding).
# Every repeat is bounded: a crafted or minified line must not make the match slow.
_SECRET_NAME = (r"(?:passw(?:or)?d|passphrase|pwd|(?<![A-Za-z])pass(?![A-Za-z])|(?-i:(?<=[A-Za-z])Pass(?![a-z]))|"  # DB_PASS, smtpPass, DBPass
                r"(?:db|pg|smtp|mysql)pass(?![A-Za-z])|"
                r"secret|token|credential|api[_\-]?key|access[_\-]?key|private[_\-]?key|"
                r"encryption[_\-]?key|signing[_\-]?key|account[_\-]?key|connection[_\-]?string)[\w.\-]{0,40}")
_QUOTED_SECRET = re.compile(  # name: "value", name = 'value', "name" => "value", define('NAME', 'value')
    rf"""(?i)(?P<head>(?P<name>{_SECRET_NAME})["'`]?\]?(?:\s{{0,9}}:\s{{0,9}}[A-Za-z]\w{{0,40}})?\s{{0,9}}(?P<sep>[:=!]{{1,3}}>?|,)"""
    rf"""\s{{0,9}}(?:[brfu]{{1,2}}|[@$])?)(?P<q>["'`])(?P<value>(?:(?!(?P=q)).){{3,1000}})(?P=q)""")  # b'..', f"..", @".."
_PLAIN_SECRET = re.compile(  # NAME=value, name: value, ENV NAME value: only in config files, where a value has no quotes
    rf"""(?i)^(?!\s*(?:proxy|fastcgi|uwsgi|scgi|grpc|auth)_pass\s)(\s*(?:-\s*)?(?:(?:export|ENV|ARG)\s+)?["']?[\w.\-]{{0,60}}?{_SECRET_NAME}["']?\s{{0,9}}(?:[:=]|(?<=\w)\s)\s{{0,9}})([^\s"'#][^\s#]{{2,}}.*)$""")
_CONFIG_FILE = re.compile(r"(?i)(^|/)(\.env[^/]*|[^/]*(dockerfile|containerfile|jenkinsfile)[^/]*|"
                          r"[^/]+\.(ya?ml|env|properties|ini|conf|cfg|toml|tfvars|sh|bash|npmrc))$")
_TOKEN_FORMATS = re.compile(
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_\w{20,}|github_pat_\w{20,}|glpat-[\w\-]{16,}|xox[abeoprs]-[\w\-]{10,}|"
    r"(?:sk|rk|pk)_(?:live|test)_\w{10,}|sk-[\w\-]{20,}|AIza[\w\-]{30,}|eyJ[\w\-]{8,}\.eyJ[\w\-]{8,}\.[\w\-]*|"
    # a token has a digit, mixed case or 16+ characters; "Basic authentication" has none of these
    r"(?<=(?i:bearer) )(?=[\w.~+/|\-]{0,200}\d|[\w.~+/|\-]{0,200}[a-z][\w.~+/|\-]{0,200}[A-Z]|[\w.~+/|\-]{16})[\w.~+/|\-]{8,}={0,2}|"
    r"(?<=(?i:basic) )(?=[A-Za-z0-9+/]{0,200}[\d=]|[A-Za-z0-9+/]{0,200}[a-z][A-Za-z0-9+/]{0,200}[A-Z]|[A-Za-z0-9+/]{16})[A-Za-z0-9+/]{8,}={0,2}|"
    r"(?<=://)[^\s:/@\"']{0,100}:[^\s/@\"']{1,200}(?=@)|^[\s\"']*[A-Za-z0-9+/]{40,}={0,2}[\s\"',;+]*$", re.M)
# The same without the last rule (a long line of base64), which in a finished page would also match long paths
TOKEN_ONLY = re.compile(_TOKEN_FORMATS.pattern.rsplit("|^", 1)[0], re.M)
# A reference to a secret, not a secret: ${DB_PASSWORD}, $TOKEN, {{ secret }}, <your-token>, true, 3600
_REFERENCE = re.compile(r"""(?i)^(?:\$|\{\{|<|%|!|&|\*|\||>|process\.env|os\.environ|env\(|true\b|false\b|null\b|none\b|\d{1,6}$)""")


# Quoted words next to a secret-like name that are not secrets: field names in a list, and kinds of token
_FIELD_NAME = re.compile(r"(?i)^(?:(?:confirm|new|old|current|repeat)_?pass(?:word)?|(?:access|refresh|id|csrf|reset|auth)_?token)$")
_KIND_NAME = re.compile(r"(?i)(?:type|kind|field)$")
_KIND_WORDS = {"refresh", "access", "bearer", "basic", "password", "text", "jwt"}


def _mask_quoted(text):
    spans, pos = [], 0
    while m := _QUOTED_SECRET.search(text, pos):
        # every name is looked at, also one inside an earlier value, so no match can hide the next one
        pos = m.end("name")
        name, sep, value = m["name"], m["sep"], m["value"]
        if (_REFERENCE.match(value)
                or " " in value and not re.search(r"\d", value)  # a message ("Enter your password"), not a secret
                or sep == "," and (_FIELD_NAME.match(value) or name.lower() == "pass" and value.lower() in ("fail", "skip", "warn"))
                or _KIND_NAME.search(name) and value.lower() in _KIND_WORDS):
            continue
        start, end = m.span("value")
        if spans and start <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])
    for start, end in reversed(spans):
        text = text[:start] + "[redacted]" + text[end:]
    return text


# NAME=value inside a sentence (evidence such as "compose sets DB_PASS=..."): upper-case names only, so prose stays
_ENV_ASSIGN = re.compile(r"\b([A-Z0-9_]{0,40}(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]{0,40}"
                         r"(?:=|:\s?(?=[^\s,;]{0,200}\d)))(?![$<{\[\"'`])([^\s\"'`,;)]{3,200})")
# Locations and ids, not text: masking them would break links and the history
_NOT_TEXT = {"file", "path", "id", "ids", "ref", "reviewed", "dropped_ids", "rule", "source", "loc"}


def mask_all(value, file=""):
    """mask_secrets() on every text inside a finding or a review."""
    if isinstance(value, dict):
        return {k: v if k in _NOT_TEXT else mask_all(v, value.get("file") if isinstance(value.get("file"), str) else file)
                for k, v in value.items()}
    if isinstance(value, list):
        return [mask_all(v, file) for v in value]
    return mask_secrets(value, file) if isinstance(value, str) else value


def mask_secrets(text, file=""):
    """Replace secret values in a piece of source code. `file` decides if values without quotes count (config files)."""
    if not text:
        return text
    text = _mask_quoted(text)
    if _CONFIG_FILE.search(file or ""):
        text = "\n".join(m[1] + "[redacted]" if (m := _PLAIN_SECRET.match(l)) and not _REFERENCE.match(m[2]) else l
                         for l in text.split("\n"))
    text = _ENV_ASSIGN.sub(lambda m: m[1] + "[redacted]", text)
    return _TOKEN_FORMATS.sub("[redacted]", text)


def redact(value, secrets):
    if isinstance(value, dict):
        return {k: redact(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, secrets) for v in value]
    if isinstance(value, str):
        for s in sorted(secrets, key=len, reverse=True):
            value = re.sub(rf"(?<!\w){re.escape(s)}(?!\w)", "[redacted]", value)
    return value


def recheck_test(scan, review):
    """A function that says whether this run looked again for an earlier finding, so its absence means Fixed.
    The same check must have run on that file: a scanner-only run says nothing about what the AI review found."""
    import history
    meta, root = scan["meta"], Path(scan["meta"]["root"])
    mode, changed = meta["mode"], meta.get("changedFiles")
    focus, unread = ai_run(meta, review)
    read = set(review.get("reviewed") or [])

    def tool_ran(rec):
        file, best = rec.get("file"), None
        rows = [t for t in scan["tools"] if t["tool"] == rec["source"]]
        if rec["source"] == "osv-scanner" and Path(file or "").name in NODE_LOCKS:
            # npm packages: osv-scanner reads them only without node_modules, else web-secure-verification does
            npm = [t for t in scan["tools"] if t["tool"] == "web-secure-verification"]
            return any(t["status"] == "ran" and file in t.get("lockfiles", ()) for t in rows) or \
                bool(npm) and all(t["status"] == "ran" for t in npm)
        if not file:
            return bool(rows) and all(t["status"] == "ran" for t in rows)
        for t in rows:  # the most specific project that holds the file decides (web/ before .)
            proj = os.path.normpath(t["project"])
            if proj == "." or file == proj or file.startswith(proj + "/"):
                if best is None or len(proj) > len(best[0]):
                    best = (proj, t)
        return bool(best) and best[1]["status"] == "ran" and \
            (rec.get("rule") or "").split(":")[0] not in best[1].get("skipped_rules", ())

    def rechecked(rec):
        file = rec.get("file")
        if rec.get("source") == "gitleaks":  # deleting the line leaves the secret in git history: only a full scan can tell
            return mode == "full" and tool_ran(rec)
        if file and root.is_dir() and not (root / file).exists():
            # The code is gone, if it was ever there: an anchor proves that the review pointed to a real line.
            return rec.get("source") != "ai" or bool(rec.get("anchor")) or (mode == "full" and focus >= _ALL)
        if rec.get("source") == "ai":
            if not file:  # about the project as a whole: only a complete review of all of it can tell
                return mode == "full" and focus >= _ALL and not unread
            return focus >= _ALL and file in read
        return history.covered(file, mode, changed) and tool_ran(rec)

    return rechecked


def check_locations(root, findings):
    """No evidence, no confirmed finding: an AI finding must point to a file and a line that exist. One that does
    not is kept, but as "Needs manual test", with the reason."""
    if not Path(root).is_dir():
        return
    for f in findings:
        category = f.get("category", "security")
        if f.get("source") != "ai" or f["status"] != "confirmed" or category not in ("security", "compliance"):
            continue
        # a compliance gap such as "no privacy policy" has no file or line to point to
        serious = f["severity"] in ("critical", "high") and category == "security"
        if not f.get("file"):
            problem = "The review gave no file for it." if serious else None
        elif not f.get("line"):
            exists = source_line(root, f["file"], 1) is not None
            problem = f"The file {f['file']} was not found in the project." if not exists else \
                "The review gave no line for it." if serious else None
        else:
            problem = None if source_line(root, f["file"], f["line"]) is not None else \
                f"{f['file']}:{f['line']} does not exist in the project."
        if problem:
            f["status"], f["evidence_problem"] = "suspicion", problem + " Check it by hand before you rely on it."


_VALUES = re.compile(r"""(["'`])(?:(?!\1).)*\1|(?<=[=:])\s*\S.*""")  # quoted and assigned values


def add_anchors(root, findings):
    """Remember the flagged line (hashed) so history can follow a finding when its line number changes."""
    import history
    for f in findings:
        if not (f.get("file") and f.get("line")):
            continue
        line = source_line(root, f["file"], f["line"])
        if line and is_secret_finding(f):
            # Only the shape of the line is hashed, never the value. Two secrets can share a shape, so it
            # identifies the line only when no other line in the file has it.
            shape = lambda l: history.anchor(_VALUES.sub("", l))
            lines = (Path(root) / f["file"]).read_text(encoding="utf-8", errors="ignore").splitlines()
            line = _VALUES.sub("", line) if [shape(l) for l in lines].count(shape(line)) == 1 else None
        if line and history.anchor(line):
            f["anchor"] = history.anchor(line)


def relocate(root, findings):
    """A carried finding has the line number of an earlier scan. Move it to where its code is now; when the code
    cannot be found, mark it so the report does not show other lines as its evidence."""
    import history
    if not Path(root).is_dir():
        return
    root = Path(root).resolve()
    for f in findings:
        if not (f.get("carried") and f.get("file") and f.get("line")):
            continue
        if is_secret_finding(f):  # its value is not in this run's redaction list: show no code at all
            f["moved_away"] = True
            continue
        try:
            p = (root / f["file"]).resolve()
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines() if root in p.parents else []
        except (OSError, ValueError):
            lines = []
        found = [n for n, l in enumerate(lines, 1) if f.get("anchor") and history.anchor(l) == f["anchor"]]
        if found:
            f["line"] = min(found, key=lambda n: abs(n - f["line"]))
        else:
            f["moved_away"] = True


def source_line(root, file, line):
    """One line of a project file, or None when the file or the line does not exist (or is outside the project)."""
    root = Path(root).resolve()
    try:
        p = (root / file).resolve()
        if root not in p.parents or line < 1:
            return None
        return p.read_text(encoding="utf-8", errors="ignore").splitlines()[line - 1]
    except (OSError, IndexError, ValueError, TypeError):
        return None


def cmd_report(a):
    d = Path(a.dir).resolve()
    scan = json.loads((d / "scan.json").read_text())
    review = tidy(json.loads((d / "review.json").read_text())) if (d / "review.json").exists() else {}
    if review:
        asked, answered = len(list(d.glob("review-files-*.txt"))), len(list(d.glob("review-[0-9]*.json")))
        if asked > answered and not review.get("unread_why"):
            review["unread_why"] = f"{asked - answered} of {asked} review passes returned no result; the error was not recorded."
        if not review.get("compliance") and not review.get("compliance_why") and "compliance" in ((scan["meta"].get("ai") or {}).get("focus") or []):
            review["compliance_why"] = "The compliance check returned no result in this scan; the error was not recorded."
    merged = merge(scan, review)  # fills defaults such as source="ai" on findings the review added
    secrets = secret_literals(scan["meta"]["root"], merged)
    # the project's own name and branch are on the cover: redacting them would blank ordinary text
    secrets = not_in_names(secrets, [Path(scan["meta"]["root"]).name, scan["meta"].get("branch")])
    check_locations(scan["meta"]["root"], merged)
    add_anchors(scan["meta"]["root"], merged)
    review = redact(review, secrets)
    import report_html
    import history
    fixed, scan_number, snapshot = [], 1, None
    scan["meta"]["created"] = scan["meta"]["date"]
    if a.history:
        hist = history.load(a.history)
        today = scan["meta"]["date"][:10]
        shown = [f for f in merged if f["status"] != "false-positive"]
        combined, fixed, counters = history.reconcile(
            hist, shown, scan["meta"]["mode"], scan["meta"].get("changedFiles"), today,
            recheck_test(scan, review), [f for f in merged if f["status"] == "false-positive"])
        relocate(scan["meta"]["root"], combined)
        merged = combined + [f for f in merged if f["status"] == "false-positive"]
        scan_number = hist.get("scans", 0) + 1
        # histories written before dates were kept: the oldest finding says when the first scan was
        seen = [r["first_seen"] for r in hist.get("findings", {}).values() if r.get("first_seen")]
        scan["meta"]["created"] = hist.get("created") or min(seen, default=today)
        snapshot = {**history.snapshot(hist.get("findings", {}), combined, fixed, counters, scan_number, today),
                    "created": scan["meta"]["created"]}
    report_html.attach_evidence(scan["meta"]["root"], merged, mask=mask_secrets)  # flagged source lines, secrets masked
    # scanners and the review quote code in any text field; history (saved above) keeps the original for matching
    findings = redact([mask_all({k: v for k, v in f.items() if k != "evidence"}) | {k: f[k] for k in ("evidence",) if k in f}
                       for f in merged], secrets)
    fixed = redact(mask_all(fixed), secrets)
    review = mask_all(review)
    page = render(scan, review, findings, fixed, scan_number)
    import verify_report
    page, blanked = verify_report.scrub(page, secrets, TOKEN_ONLY)  # never hand out a report that shows a secret
    problems = verify_report.check(page, findings, scan["meta"]["root"], mask_secrets)
    if blanked:
        problems.insert(0, f"{blanked} piece(s) of text that looked like a secret were blanked out; check that nothing else reads wrong")
    if problems:
        note = "<div class='warn'><strong>Draft: the automatic check failed.</strong> " + html.escape("; ".join(problems)) + ".</div>"
        page = page.replace('<main id="main">', '<main id="main">' + note, 1)
        for p in problems:
            print(f"WARNING: report check: {p}")
    (d / "report.html").write_text(page, encoding="utf-8")
    if snapshot:  # only now: a scan without a report must not count
        history.save(a.history, snapshot)
    shown = sorted((f for f in findings if f["status"] in ("confirmed", "suspicion", "unverified")),
                   key=lambda f: f.get("category", "security") != "security")  # security first
    print(f"report: {d / 'report.html'}\noverall risk: {rating(findings, bool(review))}")
    head, gaps, assessed = report_html.compliance_status(review)
    print(f"compliance: {compliance_rating(findings, gaps, assessed)}\ncompliance checks: {head}")
    for g in coverage_gaps(scan["meta"], review):
        print(f"WARNING: {g}")
    for f in shown[:60]:
        loc = f"{f['file']}:{f['line']}" if f.get("file") and f.get("line") else (f.get("file") or "whole project (no single file)")
        tag = "" if f["status"] == "confirmed" else f" ({f['status']})"
        tag += "" if f.get("category", "security") == "security" else f" ({f['category']})"
        line = f"[{f['severity'].upper()}]{tag} {loc} - {f['title']} - {f.get('fix') or ''}"
        print(verify_report.blank(line, secrets, TOKEN_ONLY)[0][:300])
    if len(shown) > 60:
        print(f"... {len(shown) - 60} more in the report")


# ---- self-check -----------------------------------------------------------

def cmd_selftest(_):
    with tempfile.TemporaryDirectory() as t:
        root = Path(t)
        (root / "web").mkdir()
        (root / "package.json").write_text('{"private":true,"workspaces":["web"]}')
        (root / "web/package.json").write_text('{"dependencies":{"next":"15.0.0","react-native":"0.76"}}')
        (root / "api").mkdir()
        (root / "api/requirements.txt").write_text("Django==4.2\n")
        for d, dep in (("flk", "Flask==3.0"), ("fapi", "fastapi==0.110")):
            (root / d).mkdir()
            (root / d / "requirements.txt").write_text(dep + "\n")
        (root / "spa").mkdir()
        (root / "spa/package.json").write_text('{"dependencies":{"react":"19","react-dom":"19"}}')
        (root / "node_modules/x").mkdir(parents=True)
        (root / "node_modules/x/package.json").write_text('{"dependencies":{"express":"4"}}')
        for d, f in (("cms", "composer.json"), ("web/ios", "Podfile"), ("svc", "Makefile")):
            (root / d).mkdir(exist_ok=True)
            (root / d / f).write_text("")
        (root / "app").mkdir()
        (root / "app/pubspec.yaml").write_text("dependencies:\n  flutter:\n    sdk: flutter\n")
        (root / "java-svc").mkdir()
        (root / "java-svc/pom.xml").write_text("<project/>")
        (root / "kt-svc").mkdir()
        (root / "kt-svc/build.gradle.kts").write_text('plugins { kotlin("jvm") }')
        (root / "droid").mkdir()
        (root / "droid/build.gradle").write_text("plugins { id 'com.android.application' }")
        (root / "swiftapp/App.xcodeproj").mkdir(parents=True)
        got = {p["path"]: p["stacks"] for p in detect(root)}
        assert got == {"java-svc": ["jvm"], "kt-svc": ["jvm"], "droid": ["android"], "swiftapp": ["ios"], "app": ["flutter"], "web": ["next", "node", "react", "react-native"], "spa": ["node", "react"], "flk": ["flask", "python"], "fapi": ["fastapi", "python"], "api": ["django", "python"], "cms": ["php"],
                       "web/ios": ["ios"]}, got

    with tempfile.TemporaryDirectory() as t:  # Flutter checks: each rule fires on a bad sample, a safe sample stays clean
        fr = Path(t)
        (fr / "lib").mkdir()
        (fr / "android/app/src/main").mkdir(parents=True)
        (fr / "android/app/src/debug").mkdir()
        (fr / "ios/Runner").mkdir(parents=True)
        (fr / "lib/bad.dart").write_text(
            "c.badCertificateCallback = (cert, host, port) => true;\nvar u = 'http://api.example.com';\n"
            "prefs.setString('auth_token', t);\nvar r = Random(); var token = r.nextInt(9); // Random() token\n"
            "Key.fromUtf8('0123456789abcdef');\ndb.rawQuery('select * from t where id=$id');\nprint('token $t');\n")
        (fr / "lib/ok.dart").write_text(
            "var u = 'http://localhost:3000';\nRandom.secure();\nprefs.setBool('dark', true);\n// print(token)\n"
            "db.rawQuery('select * from t where id=?', [id]);\nrunZonedGuarded(() {}, (e, s) {});\n")
        (fr / "android/app/src/main/AndroidManifest.xml").write_text('<application android:allowBackup="true" android:debuggable="true">')
        (fr / "android/app/src/debug/AndroidManifest.xml").write_text('<application android:debuggable="true">')
        (fr / "android/app/build.gradle").write_text("release { signingConfig signingConfigs.debug }")
        (fr / "ios/Runner/Info.plist").write_text("<key>NSAllowsArbitraryLoads</key>\n<true/>")
        (fr / "pubspec.yaml").write_text("dependencies:\n  flutter:\n    sdk: flutter\n")
        got = scan_flutter(fr, ".", None, [])
        files = {(f["title"], f["file"]) for f in got}
        for title in ("TLS certificate check disabled", "Plain http:// URL", "Secret saved in SharedPreferences",
                      "Random() used for a security value", "Encryption key or IV hardcoded in Dart",
                      "SQL built with string interpolation", "Secret may be written to logs"):
            assert (title, "lib/bad.dart") in files, title
        for title, f in (("Android app is debuggable", "android/app/src/main/AndroidManifest.xml"),
                         ("Android backup enabled", "android/app/src/main/AndroidManifest.xml"),
                         ("Release build signed with the debug key", "android/app/build.gradle"),
                         ("iOS App Transport Security disabled", "ios/Runner/Info.plist")):
            assert (title, f) in files, title
        assert not [f for f in got if f["file"] in ("lib/ok.dart", "android/app/src/debug/AndroidManifest.xml")], got
        assert any(f["title"].startswith("pubspec.lock") for f in got) and not any("global error handler" in f["title"] for f in got)

    with tempfile.TemporaryDirectory() as t:  # native Android / iOS config rules (no Dart, no pubspec finding)
        nr = Path(t)
        (nr / "app/src/main/res/xml").mkdir(parents=True)
        (nr / "app/src/main/AndroidManifest.xml").write_text('<application android:usesCleartextTraffic="true">')
        (nr / "app/src/main/res/xml/network_security_config.xml").write_text('<base-config cleartextTrafficPermitted="true"/>')
        (nr / "lib").mkdir()
        (nr / "lib/x.dart").write_text("var u = 'http://api.example.com';")
        tl = []
        got = scan_flutter(nr, ".", None, tl, False)
        titles = {f["title"] for f in got}
        assert titles == {"Android allows cleartext HTTP", "Network security config allows cleartext HTTP"}, titles
        assert tl[0]["tool"] == "native-config-checks" and all(f["source"] == "native-config-checks" for f in got)

    with tempfile.TemporaryDirectory() as t:  # OWASP Mobile Top 10 + root / jailbreak detection
        mr = Path(t)
        (mr / "app/ios").mkdir(parents=True)
        (mr / "app/package.json").write_text('{"dependencies":{"react-native":"0.76"}}')
        (mr / "app/App.js").write_text("export default 1")
        (mr / "api").mkdir()
        (mr / "api/requirements.txt").write_text("Django==4.2\n")
        (mr / "app/ios/Podfile").write_text("")
        projs = detect(mr)
        assert mobile_roots(projs) == ["app"], mobile_roots(projs)  # app/ios is inside the app; api is not mobile
        tl = []
        got = scan_resilience(mr, "app", None, tl)
        assert [f["rule"] for f in got] == ["no-root-jailbreak-detection"] and got[0]["owasp"] == "A05", got
        assert mobile_category(got[0]) == "M7"
        (mr / "app/App.js").write_text("import JailMonkey from 'jail-monkey'")
        assert scan_resilience(mr, "app", None, []) == []
        assert mobile_category({"cwe": 295}) == "M5" and mobile_category({"cwe": "CWE-312"}) == "M9"
        assert mobile_category({"owasp": "A06"}) == "M2" and mobile_category({"mobile": "M3", "cwe": 295}) == "M3"
        scan = {"meta": {"project": "p", "date": "d", "mode": "full", "base": None, "changedFiles": None, "projects": projs,
                         "stacks": ["react-native"], "outOfScope": 0}, "tools": [], "findings": got}
        page = render(scan, {}, merge(scan, {}))
        assert "OWASP Mobile Top 10 (2024)" in page and "Insufficient Binary Protections" in page and "OWASP Mobile 2024" in page
        scan["meta"]["projects"] = [p for p in projs if p["path"] == "api"]
        assert "OWASP Mobile Top 10" not in render({**scan, "findings": []}, {}, []), "web-only repo must not get the mobile section"

    with tempfile.TemporaryDirectory() as t:  # IaC checks: Dockerfile, docker-compose, Terraform (no Kubernetes)
        ir = Path(t)
        (ir / "Dockerfile").write_text("FROM node:latest\nADD https://example.com/x.sh /x.sh\nCMD [\"node\", \"app.js\"]\n")
        (ir / "api").mkdir()
        (ir / "api/Dockerfile").write_text("FROM node:20-slim\nUSER appuser\nCMD [\"node\", \"app.js\"]\n")
        (ir / "worker.Dockerfile").write_text("FROM python:latest\nUSER worker\n")  # prefix-named variant
        (ir / "Containerfile").write_text("FROM alpine:3.19\n")  # Podman/Buildah convention, no USER
        (ir / "docker").mkdir()
        (ir / "docker/custom.build").write_text("FROM golang:latest\n")  # name matches no pattern; only reachable via compose
        (ir / "docker-compose.yml").write_text(
            "services:\n  web:\n    image: myapp:latest\n    privileged: true\n    cap_add:\n      - SYS_ADMIN\n"
            "  worker:\n    build:\n      context: .\n      dockerfile: docker/custom.build\n")
        (ir / "k8s").mkdir()
        (ir / "k8s/deploy.yaml").write_text("apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
                                            "      containers:\n        - name: app\n          privileged: true\n")
        (ir / "main.tf").write_text(
            'resource "aws_security_group_rule" "x" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
            'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
            'resource "aws_db_instance" "d" {\n  publicly_accessible = true\n  storage_encrypted = false\n}\n'
            'provider "aws" {\n  access_key = "AKIAABCDEFGHIJKLMNOP"\n  secret_key = "x"\n}\n')
        tl = []
        got = scan_iac(ir, None, tl)
        titles = {(f["title"], f["file"]) for f in got}
        assert ("Base image pinned to the `latest` tag", "Dockerfile") in titles
        assert ("ADD fetches a remote URL directly into the image", "Dockerfile") in titles
        assert ("No USER instruction: the container likely runs as root", "Dockerfile") in titles
        assert not any(f["file"] == "api/Dockerfile" for f in got), [f for f in got if f["file"] == "api/Dockerfile"]
        assert ("Base image pinned to the `latest` tag", "worker.Dockerfile") in titles  # prefix-named Dockerfile
        assert not any(f["file"] == "worker.Dockerfile" and "USER" in f["title"] for f in got)  # it has a USER
        assert ("No USER instruction: the container likely runs as root", "Containerfile") in titles  # Podman naming
        assert ("Base image pinned to the `latest` tag", "docker/custom.build") in titles  # found only via compose's `dockerfile:` key
        assert ("No USER instruction: the container likely runs as root", "docker/custom.build") in titles
        for title in ("Container image pinned to the `latest` tag", "Container runs in privileged mode",
                      "Container adds a dangerous Linux capability"):
            assert (title, "docker-compose.yml") in titles, title
        assert not any(f["file"] == "k8s/deploy.yaml" for f in got), [f for f in got if f["file"] == "k8s/deploy.yaml"]
        for title in ("Security group rule open to the entire internet (0.0.0.0/0)", "Storage bucket ACL allows public access",
                      "Database instance is publicly accessible", "Storage is not encrypted at rest",
                      "Cloud provider credentials hardcoded in Terraform"):
            assert (title, "main.tf") in titles, title
        assert tl[0]["tool"] == "iac-checks" and "5 Dockerfile(s), 1 docker-compose file(s), 1 Terraform file(s)" in tl[0]["note"]
        assert scan_iac(ir, {"api/Dockerfile"}, []) == []  # diff mode: only the changed file is read, and it is clean

    osv = {"results": [{"source": {"path": "/r/php/composer.lock"}, "packages": [
        {"package": {"name": "guzzlehttp/guzzle", "version": "7.4.0", "ecosystem": "Packagist"},
         "groups": [{"max_severity": "7.7"}, {"max_severity": "9.1"}],
         "vulnerabilities": [{"id": "GHSA-1", "aliases": ["CVE-2022-1"], "affected": [{"ranges": [{"events": [
             {"introduced": "0"}, {"fixed": "6.5.8"}]}, {"events": [{"introduced": "7.0.0"}, {"fixed": "7.4.5"}]}]}]},
             {"id": "GHSA-2", "aliases": [], "affected": [{"ranges": [{"events": [{"fixed": "7.4.3"}]}]}]}]},
        {"package": {"name": "left-pad", "version": "1.0.0", "ecosystem": "npm"},
         "vulnerabilities": [{"id": "x"}]}]}]}
    (f,) = norm_osv(osv, "/r")
    assert (f["severity"], f["file"]) == ("critical", "php/composer.lock") and "to 7.4.5 or later" in f["fix"], f
    assert "php/composer.lock" in f["fix"] and "CVE-2022-1" in f["detail"] and "(2 advisories)" in f["title"], f
    assert MANIFESTS.search("svc/pom.xml") and MANIFESTS.search("app/gradle.lockfile") and not MANIFESTS.search("app/build.gradle")
    assert MANIFESTS.search("cms/composer.lock") and MANIFESTS.search("ios/App/Podfile.lock")
    npm = {"results": [{"source": {"path": "/r/web/package-lock.json"}, "packages": [osv["results"][0]["packages"][1]]}]}
    assert norm_osv(npm, "/r") == [] and norm_osv(npm, "/r", {"web/package-lock.json"})[0]["rule"] == "left-pad"
    with tempfile.TemporaryDirectory() as t:
        (Path(t) / "apps/web").mkdir(parents=True)
        (Path(t) / "yarn.lock").write_text("")
        assert node_lockfile(Path(t), "apps/web") == "yarn.lock" and node_lockfile(Path(t), ".") == "yarn.lock"
        (Path(t) / "yarn.lock").unlink()
        assert node_lockfile(Path(t), "apps/web") is None

    wsv = {"results": [{"scanner": "code-security", "issues": [
        {"id": "code-security-eval-usage-src/a.ts-2", "title": "Use of eval()", "severity": "critical",
         "file": "src/a.ts", "line": 2, "fix": "x", "description": 'Entropy 4.9. Value starts with: "ghp_aB3d..."'}]},
        {"scanner": "outdated", "issues": [{"id": "outdated-next", "title": "Outdated", "severity": "medium"}]}]}
    a, b = norm_wsv(wsv, "web")
    assert (a["file"], a["rule"], a["owasp"], a["category"]) == ("web/src/a.ts", "code-security:code-security-eval-usage", "A03", "security"), a
    assert "ghp_" not in a["detail"] and "redacted" in a["detail"], a
    assert (b["file"], b["category"]) == ("web/package.json", "quality"), b
    assert version_at_least("8.30.1", (8, 19)) and not version_at_least("v8.18.4", (8, 19))

    bandit = {"results": [{"filename": "./app.py", "line_number": 4, "test_id": "B602", "issue_severity": "HIGH",
                           "issue_confidence": "LOW", "issue_cwe": {"id": 78}, "issue_text": "shell=True"}]}
    (f,) = norm_bandit(bandit, ".")
    assert (f["file"], f["severity"], f["owasp"], f["cwe"]) == ("app.py", "low", "A03", "CWE-78"), f

    pa = {"dependencies": [{"name": "django", "version": "3.2", "vulns": [
        {"id": "PYSEC-1", "fix_versions": ["3.2.2", "2.2.22"], "aliases": ["CVE-1"]},
        {"id": "PYSEC-2", "fix_versions": ["3.2.10"], "aliases": []}]}, {"name": "ok", "version": "1", "vulns": []}]}
    (f,) = norm_pip_audit(pa, "api", "requirements.txt")
    assert f["owasp"] == "A06" and "to 3.2.10 or later" in f["fix"] and "CVE-1" in f["detail"], f
    assert "(2 advisories)" in f["title"] and f["rule"] == "django", f

    sg = {"results": [{"check_id": "r", "path": "a.js", "start": {"line": 3}, "extra": {
        "severity": "ERROR", "message": "m", "metadata": {"owasp": ["A01:2017 - x", "A03:2021 - Injection"],
                                                         "cwe": ["CWE-79: XSS"]}}}]}
    (f,) = norm_semgrep(sg)
    assert (f["severity"], f["owasp"], f["cwe"]) == ("high", "A03", "CWE-79"), f

    (f,) = norm_gitleaks([{"RuleID": "aws", "Description": "AWS", "File": "/tmp/x/src/k.py", "StartLine": 1,
                           "Secret": "REDACTED"}], "/tmp/x")
    assert (f["file"], f["severity"]) == ("src/k.py", "critical"), f

    assert is_secret_finding({"source": "bandit", "rule": "B105"}) and not is_secret_finding({"source": "bandit", "rule": "B602"})
    assert all(TEST_PATH.search(x) for x in ("tests/a.py", "src/__tests__/a.ts", "a/test_x.py", "x.spec.ts", "cypress/e2e/a.js"))
    assert not any(TEST_PATH.search(x) for x in ("src/latest/a.py", "contest.py", "src/testing_utils.py", "app/main.py"))
    wsv2 = {"results": [{"scanner": "outdated", "issues": [{"id": "o-x", "title": "Outdated", "severity": "high"}]},
                        {"scanner": "deprecated", "issues": [{"id": "d-x", "title": "Deprecated", "severity": "low"}]}]}
    assert [f["severity"] for f in norm_wsv(wsv2, ".")] == ["low", "high"]
    assert "Possible hardcoded password" in redact("Possible hardcoded password", secret_literals_for('PW = "password"'))
    assert tail("Collecting x\nERROR: No matching distribution\nERROR:cli: ['/tmp/py', '-m']") == "ERROR: No matching distribution"
    assert tail("") == "no output" and tail("a\nb") == "b"

    changed = {"src/a.ts"}
    assert in_scope({"file": "src/a.ts"}, changed, False) and not in_scope({"file": "src/b.ts"}, changed, False)
    assert in_scope({"file": "gone.js", "source": "gitleaks", "detail": "Committed in abc12345."}, changed, False)
    assert not in_scope({"file": None}, changed, False) and in_scope({"file": None}, changed, True)
    assert MANIFESTS.search("apps/web/package.json") and not MANIFESTS.search("src/package.ts")

    scan = {"meta": {"project": "<p>", "date": "d", "mode": "full", "base": None, "changedFiles": None,
                     "stacks": [], "outOfScope": 0}, "tools": [],
            "findings": [{**finding("x", "r", "high", "<script>alert(1)</script>"), "id": "F001"},
                         {**finding("x", "r2", "low", "noise"), "id": "F002"}]}
    review = {"verdicts": {"F001": {"status": "confirmed", "title": "<script>alert(2)</script>", "fix": "Do X"}}, "rules": {"x:r2": {"status": "false-positive"}},
              "added": [finding("ai", "idor", "critical", "IDOR on /api/orders/[id]", "a.ts", 9, owasp="A01")]}
    merged = merge(scan, review)
    assert [(m["id"], m["status"]) for m in merged] == [
        ("A001", "confirmed"), ("F001", "confirmed"), ("F002", "false-positive")], merged
    assert (merged[1]["title"], merged[1]["fix"]) == ("<script>alert(2)</script>", "Do X"), merged[1]
    page = render(scan, review, merged)
    assert "<script>alert" not in page and "&lt;script&gt;" in page and "Overall risk: Critical" in page
    rep = [{**finding("semgrep", "xss", "high", "XSS"), "file": f"a{i}.js", "line": i, "id": f"F{i}", "status": "confirmed"} for i in (1, 2)]
    ex = render(scan, {"routes": [{"method": "POST", "path": "/api/x", "auth": "none", "file": "r.ts", "line": 4}]},
                [{**merged[0], "trace": "req.body.id -> db.query", "exploit": "GET /api/orders/2"}])
    assert "API routes by login check" in ex and "1 write route(s) have no authentication" in ex and "Attack path" in ex and "GET /api/orders/2" in ex
    assert "<td>Branch</td>" in page and "<td>Technology</td>" in page and "How we rate a finding" in page
    assert "mode: full" in page
    assert "base: origin/x (--base)" in scan_options({"mode": "diff", "base": "origin/x", "options": {"mode": "diff", "base": "origin/x", "types": "sast"}})
    assert "Security Audit &amp; Code Review" in ex and "window.print()" in ex and "<b>Prepared by: Zignuts Security Intelligence</b>" in ex and "Audit ID" in ex and "data:image/png" in ex
    assert "Security score" in ex and "Detailed findings" in ex and "Action plan" not in ex and "id='f-SEC-01'" in ex and "Do these first" in ex and "B. All findings" in ex and "Security vulnerabilities (1)" in ex and "Phase 1" not in ex and "sprint" not in ex
    skipped = render({**scan, "tools": [tool("osv-scanner", ".", "skipped", "no lockfile")]}, {}, [])
    assert "Why:</b> no lockfile" in skipped and "Not covered:" in skipped and "1 check(s) did not run" in skipped
    grouped = render(scan, {}, rep)
    assert grouped.count("<details class='finding'") == 1 and "and 1 more place(s)" in grouped and "a2.js:2" in grouped
    assert "id='f-SEC-02'" in grouped, "every id in a grouped card is a link target"
    linked = render(scan, {"top_risks": [{"title": "Gone", "ids": ["A009"]}, {"title": "Real", "ids": ["F1"]}]}, [dict(rep[0])])
    hrefs, targets = set(re.findall(r"href=['\"]#([^'\"]+)", linked)), set(re.findall(r"id=['\"]([^'\"]+)", linked))
    assert hrefs <= targets and "Gone.</strong>" in linked and "Gone.</strong> (" not in linked, hrefs - targets  # unknown id: no dead link
    # a category is PASS only when this run really checked it
    m0 = {**scan["meta"], "stacks": ["node-api"]}
    state = lambda cat, tools, rv, **m: check_state(cat, {**m0, **m}, tools, rv)[0]
    secrets_only, sg = [tool("gitleaks", ".", "ran")], tool("semgrep", ".", "ran")
    assert {state(k, secrets_only, {}) for k in OWASP} == {"NOT CHECKED"}
    assert state("A05", [sg], {}) == "PASS" and state("A01", [sg], {}) == "NOT CHECKED"
    assert state("A02", [sg, tool("iac-checks", ".", "skipped", na=True)], {}) == "PASS"  # no Dockerfile is not a gap
    assert state("A02", [sg, tool("iac-checks", ".", "failed")], {}) == "PARTLY CHECKED"
    full_rv = {"routes": [{"path": "/"}]}
    assert {k for k in OWASP if state(k, [], full_rv) != "PASS"} == {"A03"}, "the AI review does not check known CVEs"
    assert state("A01", [], {"summary": {}}) == "PARTLY CHECKED"  # no route list: access control is not a pass
    quick = {"ai": {"focus": ["authz", "data", "keys"], "unread": 0}}
    assert state("A07", [], full_rv, **quick) == "NOT CHECKED" and state("A01", [], full_rv, **quick) == "PARTLY CHECKED"
    assert state("A05", [], full_rv, **quick) == "PASS"
    assert state("A05", [], full_rv, ai={"unread": 7}) == "PARTLY CHECKED"
    page_q = render({**scan, "findings": [], "meta": {**m0, **quick}}, full_rv, [])
    assert "Not reviewed: Authentication, Endpoints, Confidentiality" in page_q and "This was a limited review" in page_q
    assert "This was a limited review" not in render({**scan, "findings": [], "meta": m0}, full_rv, [])
    assert "NOT checked" in grouped and "Only the AI review can check this" in grouped
    assert "Coverage warning" in grouped and "Overall risk: Not assessed" in render(scan, {}, [])  # no review: never "No confirmed issues"
    assert "Overall risk: No confirmed issues" in render(scan, {"summary": {}}, []) and "Coverage warning" not in render({**scan, "meta": {**scan["meta"], "stacks": ["python"]}}, {"summary": {}}, [])
    import business, compliance
    prof = business.build({"product": {"value": "Online pharmacy", "status": "known"},
                           "countries": [{"name": "Germany", "status": "known", "evidence": "de.json"}],
                           "data": ["<email>"], "signals": {"payments": {"value": True, "status": "assumed"}}})
    rules, skipped = compliance.select(prof)
    assert [(r["id"], r["state"]) for r in rules][:2] == [("gdpr", "Applies"), ("pci", "Likely")] and skipped, rules
    ids = lambda profile: [r["id"] for r in compliance.select(profile)[0]]
    assert ids(business.build({}))[0] == "gdpr" and compliance.select(business.build({}))[0][0]["state"] == "Please confirm"
    given = business.build({"signals": {"payments": {"value": True, "status": "known"}}},
                           [("project file", {"payments": False, "countries": "India, Jordan"})])
    assert {"dpdp", "cert-in", "jordan", "pci"} <= set(ids(given)) and given["signals"]["payments"]["value"] is True, given
    assert business.build("junk")["countries"] == [] and business.answer("live", "maybe") is None
    cp = {"checks": [{"id": "P1", "status": "fail", "evidence": "a.js:1"}, "junk", {"id": "GDPR1", "status": "odd"}]}
    rows = compliance.results(prof, cp)
    assert len(rows) == len(compliance.check_list(rules)) and {r["status"] for r in rows} == {"fail", "not-verified"}
    page = render(scan, {"profile": prof, "compliance": cp}, [])
    assert "Online pharmacy" in page and "Result: Not compliant." in page and "&lt;email&gt;" in page and "PCI DSS v4.0.1" in page
    assert "not legal advice" in page and "is compliant" not in page
    import report_html
    part = {"profile": prof, "compliance": {"checks": [{"id": "P1", "status": "pass"}, {"id": "P2", "status": "partial"},
                                                      {"id": "P3", "status": "fail"}, {"id": "P4", "status": "not-applicable"}]}}
    gdpr = report_html.compliance_areas(part)[0]
    assert (gdpr["level"], gdpr["pct"], gdpr["met"], gdpr["partly"], gdpr["not_met"], gdpr["unknown"]) == ("Partial compliance", 50, 1, 1, 1, 11), gdpr
    every = {"profile": prof, "compliance": {"checks": [{"id": c[0], "status": "pass"} for c in compliance.check_list(rules)]}}
    assert {(a["level"], a["pct"]) for a in report_html.compliance_areas(every)} == {("Compliant", 100)}
    assert report_html.compliance_areas({"profile": prof}) == []
    noisy = render(scan, {"summary": {"executive": "Theme files only.", "joined": True}}, [])
    assert "Theme files only" not in noisy and "No Critical or High security finding" in noisy
    assert report_html.brief("One. Two.\n\nThree is far too long.", 12) == "One. Two." and report_html.brief("A long first sentence.", 5) == "A long first sentence."
    assert "Compliance: Partial (GDPR 50%)" in render(scan, part, [])
    kind = lambda **k: report_html.finding_type({"source": "ai", "title": "t", **k}, k.get("topic", ""))
    assert [kind(), kind(title="API key in app"), kind(source="iac-checks"), kind(category="compliance"), kind(category="quality")] == [
        "vuln", "secret", "build", "comp", "code"]
    assert "Not assessed" in render(scan, {}, [])
    assert "<b>100%</b>" in render(scan, {"profile": prof, "compliance": {"checks": [{"id": "P1", "status": "pass"}]}}, [])
    import health
    assert health.version_of("Next.js", "^14.2.1") == "14" and health.version_of("Django", "==4.2.3") == "4.2"
    assert health.version_of("Node.js", ">=18") is None and health.version_of("Next.js", "14 || 15") is None
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "package.json").write_text('{"dependencies":{"next":"^14.0.0","vue":"^3.4.0","@angular/core":"~20.0.0"},"engines":{"node":">=18"}}')
        rows, ended = health.support(d, [{"path": "."}], datetime.date(2026, 11, 1))
        got = {r["framework"]: r["status"] for r in rows}
        assert got == {"Next.js": "ended", "Vue": "unknown", "Angular": "ending", "Node.js": "unknown"}, got
        assert {e["rule"] for e in ended} == {"nextjs-14", "angular-20"}, ended
        assert set(detect(d)[0]["stacks"]) >= {"next", "vue", "angular"}
        for i in range(20):
            (d / f"m{i}.js").write_text("x\n")
        (d / "huge.js").write_text("x\n" * 1200)
        names = [f"m{i}.js" for i in range(20)] + ["huge.js"]
        assert [f["rule"] for f in health.code_health(d, names)] == ["very-large-files", "no-tests"]
        assert [f["rule"] for f in health.code_health(d, names + ["tests/a.js"])] == ["very-large-files"]
    import standards
    assert [standards.web({"owasp": o}) for o in ("A01", "A02", "A03", "A05", "A06", "A10")] == ["A01", "A04", "A05", "A02", "A03", "A01"]
    assert standards.web({"owasp": "A05", "cwe": "CWE-209"}) == "A10" and standards.web({}) is None
    assert standards.api({"cwe": "CWE-639"}) == "API1" and standards.api({"api": "API99"}) is None
    f3 = {**finding("ai", "x", "high", "T", "a.js", 1, owasp="A03", cwe="CWE-89"), "status": "confirmed", "llm": "LLM01"}
    page3 = render({**scan, "meta": {**scan["meta"], "stacks": ["node-api"]}}, {"summary": {}}, [f3])
    assert "A05 Injection" in page3 and "API Security Top 10" in page3 and "LLM01 Prompt Injection" in page3 and "2021" not in page3
    import verify_report
    f4 = {**finding("ai", "x", "low", "T", "a.js", 1), "status": "confirmed", "did": "SEC-01", "evidence": [{"loc": "a.js:1", "code": "x = 1"}]}
    good = "<a href='#f-SEC-01'>s</a><details id='f-SEC-01'></details>This report records <strong>1 findings"
    with tempfile.TemporaryDirectory() as t:
        Path(t, "a.js").write_text("x = 1\n")
        run4 = lambda page, f=f4: verify_report.check(page, [f], t, mask_secrets)
        assert run4(good) == []
        assert "lead nowhere" in run4(good + "<a href='#gone'>g</a>")[0]
        assert "counts" in run4(good.replace("1 findings", "2 findings"))[0]
        assert "no longer match" in run4(good, {**f4, "evidence": [{"loc": "a.js:1", "code": "y = 2"}]})[0]
    scrub = lambda page, secrets=(): verify_report.scrub(page, secrets, TOKEN_ONLY)
    assert scrub("<p>pa55-word-9</p><a title='pa55-word-9'>x</a>", ["pa55-word-9"]) == ("<p>[redacted]</p><a title='[redacted]'>x</a>", 2)
    assert scrub("<p> password </p>", ["password"])[1] == 0
    assert "ghp_" not in scrub(f"<td>ghp_{'a1' * 15}</td>")[0]
    for harmless in ("<td>://localhost:3000&quot;&gt;@admin</td>", f"<td>{'src/components/' * 4}index</td>",
                     "<style>.a{b:c}</style><img src='data:image/png;base64,AKIAABCDEFGHIJKLMNOP'>"):
        assert scrub(harmless) == (harmless, 0), harmless
    # status and severity words from a model never hide a finding from --fail-on
    odd = merge({"findings": []}, {"added": ["junk", {"title": "t", "status": "True Positive", "severity": "Critical",
                                                     "owasp": ["A01"], "effort": 2, "api": {"x": 1}},
                                             {"title": "u", "status": "maybe", "severity": "moderate"}],
                                   "verdicts": [], "rules": "x"})
    assert [(f["status"], f["severity"]) for f in odd] == [("confirmed", "critical"), ("unverified", "medium")], odd
    assert odd[0]["owasp"] == "A01" and odd[0]["effort"] == "2" and odd[0]["api"] is None
    assert standards.web({"owasp2025": ["A01"]}) is None and standards.api({"api": ["API1"]}) is None
    # compliance: any reasonable shape is read, and an unreadable one is "not assessed", never "no gaps"
    assert compliance.answers({"checks": {"p1": "FAIL"}})["P1"]["status"] == "fail"
    for bad in (None, {"checks": ["junk"]}, {"checks": [{"id": "P1"}]}, {"checks": "FAIL"}):
        assert compliance.answers(bad) == {}, bad
    assert compliance.results(business.build({}), {"checks": [{"id": "nope", "status": "pass"}]}) == []
    rules = lambda *names, **sig: {r["id"] for r in compliance.select(business.build(
        {"countries": [{"name": n, "status": "known"} for n in names], "signals": {k: {"value": v} for k, v in sig.items()}}))[0]}
    assert "gdpr" in rules("UK", ai=True) and "eu-ai" not in rules("UK", ai=True)
    assert {"gdpr", "eu-ai"} <= rules("The Netherlands", ai=True) and {"gdpr", "eu-ai"} <= rules("EU/EEA", ai=True)
    assert "saudi" in rules("Kingdom of Saudi Arabia") and "uae" in rules("Dubai") and "gdpr" in rules("Northern Ireland")
    for word, want in (("critical (CVSS 9.8)", "critical"), ("CRITICAL/HIGH", "critical"), ("Very High", "high"),
                       (["critical"], "critical"), ("Blocker", "critical"), ("P0", "high"), ("", "medium")):
        assert merge({"findings": []}, {"added": [{"title": "t", "severity": word}]})[0]["severity"] == want, word
    scanned = {"findings": [{**finding("semgrep", "r", "critical", "t"), "id": "F001"}]}
    assert merge(scanned, {"verdicts": {"F001": {"status": "confirmed", "severity": "unchanged"}}})[0]["severity"] == "critical"
    messy = tidy({"added": ["junk", {"title": {"a": 1}, "detail": None, "file": ["a.js"], "id": ["A001"]}],
                  "verdicts": [1], "reviewed": [{"x": 1}, "a.js"], "summary": "text", "routes": [{"path": ["/"]}], "keep": 1})
    assert messy == {"added": [{"title": "", "detail": "", "file": "a.js", "id": "A001"}], "verdicts": {}, "reviewed": ["a.js"],
                     "summary": {"executive": "text"}, "routes": [{"path": "['/']"}], "keep": 1}, messy
    assert not_in_names({"acme-shop", "Zq81-word"}, ["acme-shop-api", None]) == {"Zq81-word"}
    assert scrub("<p data-text='app_hunter22xy'>x</p>", ["Hunter22Xy"]) == ("<p data-text='app_[redacted]'>x</p>", 1)
    assert compliance.answers({"checks": {"P1": "missing"}})["P1"]["status"] == "fail"
    assert {"gdpr", "eu-ai"} <= rules("Germany and France", ai=True) and "gdpr" in rules("European Economic Area")
    assert "gdpr" in rules("Republic of Ireland") and compliance.split_names("Trinidad and Tobago") == ["Trinidad and Tobago"]
    with tempfile.TemporaryDirectory() as t:
        Path(t, "package.json").write_text('{"dependencies": {"vue": "^2.6.14"}}')
        Path(t, "composer.json").write_text('{"require": {"php": "^8.1"}}')
        Path(t, "requirements.txt").write_text("Django~=3.2\n")
        rows = {r["framework"]: r["status"] for r in health.support(Path(t), [{"path": "."}])[0]}
        assert rows == {"Vue": "ended", "PHP": "unknown", "Django": "ended"}, rows
    for framework, spec, line in (("PHP", "^8.1", None), ("PHP", "~8.1", None), ("Django", "~=5.0", None), ("Django", "~=4.2.1", "4.2"),
                                  ("Vue", "^2.6.14", None), ("Vue", "~2.6.14", "2.6"), ("Django", "==4.2", "4.2"), ("Angular", "~20.0.0", "20")):
        assert health.version_of(framework, spec) == line, (framework, spec)
    with tempfile.TemporaryDirectory() as t:
        Path(t, "package.json").write_text('{"engines": "node 18", "dependencies": ["x"]}')
        assert health.declared(Path(t), ".") == []
    kept = render({**scan, "tools": [], "findings": []}, {"summary": {}}, [], None, 3)
    assert "<dt>Version</dt><dd>3</dd>" in kept and "<dt>Created</dt>" in kept and "Poppins" not in kept and "Risk context" not in kept
    assert _fmt_date("2026-12-30") == "30/12/2026" and _fmt_date("2026-12-30T13:05") == "30/12/2026 01:05 PM"
    assert secret_literals_for("VALUES('a@b.test','admin123','admin')") >= {"admin123"}
    assert "admin" not in secret_literals_for("password = 'admin'")
    assert secret_literals_for('{"Content-Type": "application/json", "key": "hunter2pass"}') == {"hunter2pass"}
    assert redact("sends application/json", secret_literals_for("k = 'hunter2pass'; t = 'text/html'")) == "sends application/json"
    law = lambda sev, status="confirmed": {"category": "compliance", "severity": sev, "status": status}
    assert rating([law("high")]) == "High" and rating([law("critical")]) == "Critical"
    assert rating([law("medium")]) == "No confirmed issues" and rating([law("high", "suspicion")]) == "No confirmed issues"
    assert compliance_rating([law("medium")], 0, True) == "Moderate" and compliance_rating([], 2, True) == "2 gap(s)"
    assert compliance_rating([], 0, False) == "Not assessed" and compliance_rating([], 0, True) == "No gaps seen in code"
    big = {**scan["meta"], "tooBig": ["a.js"]}
    assert check_state("A05", big, [], {"summary": {}})[0] == "PARTLY CHECKED"
    assert any("200 KB" in g for g in coverage_gaps(big, {"summary": {}})) and any("200 KB" in g for g in coverage_gaps(big, {}))
    srv = {**scan, "meta": {**scan["meta"], "stacks": ["node-api"]}}
    assert "route inventory" in render(srv, {"summary": {}}, []) and "route inventory" not in render(srv, {"routes": [{"method": "GET", "path": "/", "auth": "none"}]}, [])
    assert not coverage_gaps({**srv["meta"], "mode": "deps"}, {"summary": {}})

    (f,) = norm_bandit({"results": [{"filename": "s.py", "line_number": 3, "test_id": "B105", "issue_severity": "LOW",
                                     "issue_text": "Possible hardcoded password: 'hunter22'", "code": "PW = 'hunter22'"}]}, ".")
    assert "hunter22" not in json.dumps(f), f
    with tempfile.TemporaryDirectory() as t:
        Path(t, "i.php").write_text('$db = new PDO("mysql:host=h", "root", "s3cr3tpw");\n$h = md5($_POST[\'password\']);\n'
                                    "$c = ['password' => 'hunter22'];\n")
        php = [{**finding("ai", "hardcoded-credentials", "high", "x"), "file": "i.php", "line": 1},
               {**finding("ai", "weak-password-hash", "high", "x"), "file": "i.php", "line": 2},
               {**finding("ai", "hardcoded-credentials", "high", "x"), "file": "i.php", "line": 3}]
        got = secret_literals(t, php)
        assert {"root", "s3cr3tpw", "hunter22"} <= got and "password" not in got, got
        assert redact("md5($_POST['password']) in i.php", secret_literals(t, php)) == "md5($_POST['password']) in i.php"
    with tempfile.TemporaryDirectory() as t:
        Path(t, "server.js").write_text('app.post("/login", (q, r) => jwt.sign(u, "secret123"));\n'
                                        'localStorage.setItem("accessToken", token);\n')
        found = [{**finding("semgrep", "hardcoded-credential", "high", "Hard-coded credential"), "file": "server.js", "line": 1},
                 {**finding("ai", "token-storage", "high", "Auth token in localStorage"), "file": "server.js", "line": 2}]
        secrets = secret_literals(t, found)
        assert secrets == {"secret123"}, secrets
        assert redact({"note": ["signed with 'secret123' via POST /login"]}, secrets) == \
            {"note": ["signed with '[redacted]' via POST /login"]}
    fake = "FakePassw0rd99"  # secret values near a finding never reach the report, flagged or not
    for file, line in (("docker-compose.yml", f"      POSTGRES_PASSWORD: {fake}"), ("docker-compose.yml", f"      - DB_PASSWORD={fake}"),
                       (".env.production", f"API_KEY={fake}"), ("Dockerfile", f"ENV DB_PASSWORD {fake}"), ("app.properties", f"spring.datasource.password={fake}"),
                       ("a.ts", f"const jwtSecret: string = '{fake}';"), ("a.ts", f"password: `{fake}`,"), ("a.json", f'"password": "{fake}"'),
                       ("a.php", f"'password' => '{fake}',"), ("a.php", f"define('DB_PASSWORD', '{fake}');"), ("a.py", f"if password == '{fake}':"),
                       ("a.js", f"connect('postgres://app:{fake}@db:5432/x')"), ("a.js", "const k = 'AKIA" + "A1B2C3D4E5F6G7H8'"),
                       ("key.ts", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"),
                       ("a.js", f"const DB_PASS = '{fake}'"), ("docker-compose.yml", f"  DB_PASS: {fake}"), (".env", f"SMTP_PASS={fake}"),
                       ("a.js", f"auth: {{ user: u, pass: '{fake}' }}"), ("a.ts", f"const smtpPass = '{fake}'"), ("a.py", f"SECRET_KEY = b'{fake}'"),
                       ("a.cs", f'var password = @"{fake}";'), ("a.js", f"Authorization: 'Bearer {fake}'"), ("a.sh", f"curl -H 'Authorization: Basic {fake}AB12='"),
                       ("a.js", f"define('API_SECRET', '{fake}')"), ("a.ts", f"tokenType: '{fake}'"),
                       ("a.js", f"login('admin', pass, 'token', '{fake}')"), ("a.js", f"['pass', 'password', '{fake}']"),
                       ("a.js", "{ pass: \"run --password='%s' now\" }" % fake), ("a.js", "'&pass=' + enc({password: \"%s\"}) + ''" % fake),
                       ("a.ts", f"passwordField: '{fake}'"), ("a.ts", f"const DBPass = '{fake}'"), ("a.ts", f"PGPASS = '{fake}'"),
                       ("a.js", f"login('pass', '{fake}')"), ("a.js", f"'BEARER {fake}'"), ("Dockerfile", f"ENV DB_PASS {fake}")):
        got = mask_secrets(line, file)
        assert "[redacted]" in got and fake not in got and "A1B2C3D4" not in got, (file, line, got)
    for value in ("Basic YWRtaW46YWRtaW4=", "Basic dXNlcjpwYXNz", "Bearer 3|kJshdfKJHsdf87sdfkjhsdf", "Bearer abcdefghijklmnopqrst"):
        assert value.split()[1] not in mask_secrets(f"'{value}'", "a.js"), value
    for file, line in (("a.ts", "const token = req.headers.authorization;"), ("a.ts", "password: process.env.DB_PASSWORD,"),
                       ("docker-compose.yml", "      POSTGRES_PASSWORD: ${DB_PASSWORD}"), ("docker-compose.yml", "    image: postgres:latest"),
                       ("a.yml", "tokenExpiry: 3600"), ("a.ts", "await this.repo.findOne({ where: { id } });"), ("a.ts", "url: 'https://api.example.com/v1'"),
                       ("a.ts", "if (!user.password) throw new Error('x');"), ("a.ts", "passwordRequired: 'Enter your password',"), ("Dockerfile", "FROM node:latest"),
                       ("a.ts", "const fields = ['password', 'confirmPassword']"), ("a.ts", "x('token', 'access_token')"),
                       ("a.ts", "if (body.tokenType !== 'refresh') throw e"), ("a.ts", "const r = ['pass', 'fail']"),
                       ("a.ts", "compass = 'north'; bypass: 'never'"), ("a.ts", "headers.auth = `Bearer ${token}`"), ("a.md", "Basic authentication"), ("a.md", "Basic Authentication"), ("a.md", "Bearer authentication"),
                       ("nginx.conf", "    proxy_pass http://backend:8080;"), ("nginx.conf", "fastcgi_pass unix:/run/php.sock;")):
        assert mask_secrets(line, file) == line, (file, line, mask_secrets(line, file))
    import time
    t0 = time.process_time()
    for w in ("token" * 400, "secret-" * 300, "-" * 2000, "://a:" * 400, "token: a " * 220, "_pass" * 400, "Bearer " * 300):
        mask_secrets(w, "a.yml")
    assert time.process_time() - t0 < 2, "a crafted line must not make the report hang"
    with tempfile.TemporaryDirectory() as t:
        Path(t, "docker-compose.yml").write_text(f"db:\n  image: postgres:latest\n  environment:\n    POSTGRES_PASSWORD: {fake}\n")
        Path(t, "scan.json").write_text(json.dumps({"meta": {**scan["meta"], "root": t}, "tools": [], "findings": [
            {**finding("iac-checks", "latest", "low", "latest tag", "docker-compose.yml", 2), "id": "F001"}]}))
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_report(argparse.Namespace(dir=t, history=None))
        page_s = Path(t, "report.html").read_text()
        assert fake not in page_s and "POSTGRES_PASSWORD: [redacted]" in page_s
    with tempfile.TemporaryDirectory() as t:  # no text of the review reaches the report unmasked
        Path(t, "a.js").write_text("x\n")
        leak = f"const password = '{fake}'"
        Path(t, "scan.json").write_text(json.dumps({"meta": {**scan["meta"], "root": t}, "tools": [], "findings": []}))
        Path(t, "review.json").write_text(json.dumps({
            "profile": {"product": {"value": leak}}, "compliance": {"checks": [{"id": "P1", "status": "fail", "evidence": leak},
                                                  {"id": "P2", "status": "fail", "evidence": f"compose sets DB_PASS={fake}"}]},
            "summary": {"executive": leak}, "strengths": [leak], "manual_checks": [leak],
            "top_risks": [{"title": "R", "text": leak, "ids": ["A001"]}],
            "added": [{"rule": "r", "severity": "high", "title": leak, "file": "a.js", "line": 1, "trace": leak,
                       "exploit": leak, "fix": leak, "note": leak, "detail": leak}]}))
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            cmd_report(argparse.Namespace(dir=t, history=None))
        page_g = Path(t, "report.html").read_text()
        assert fake not in page_g and fake not in printed.getvalue() and "compose sets DB_PASS=[redacted]" in page_g
    for line in ("Set DB_PASSWORD in the environment", "TOKEN: missing", "SECRET_KEY=${SECRET_KEY}", "PASSWORD_RESET: enabled"):
        assert mask_secrets(line) == line, mask_secrets(line)

    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "package.json").write_text('{"dependencies":{"a":"latest","b":"github:x/y","c":"^1.0.0"}}')
        (d / "node_modules/hooky").mkdir(parents=True)
        (d / "node_modules/hooky/package.json").write_text('{"scripts":{"postinstall":"node x.js"}}')
        (d / "requirements.txt").write_text("--extra-index-url https://x/simple\nflask==3.0\nrequests\nrich>=13\ndjango<5\n")
        got = {(f["rule"], f["file"]): f for f in scan_supply_chain(d, ".", {"node", "python"}, [])}
        assert set(got) == {("unpinned-or-url-dependency", "package.json"), ("no-lockfile", "package.json"),
                            ("install-scripts", "package.json"), ("extra-index-url", "requirements.txt"),
                            ("unpinned-or-url-dependency", "requirements.txt")}, set(got)
        det = got[("unpinned-or-url-dependency", "package.json")]["detail"]
        assert "a@latest" in det and "b@github:x/y" in det and "c@" not in det, det
        rdet = got[("unpinned-or-url-dependency", "requirements.txt")]["detail"]
        assert rdet == "requests", rdet  # `flask==3.0`, `rich>=13`, `django<5` all state a version
    t = []
    assert guarded("x", ".", t, lambda: 1 / 0) == [] and t[0]["status"] == "failed" and "ZeroDivisionError" in t[0]["note"]
    (sg,) = norm_semgrep({"results": [{"check_id": "r", "path": "a.py", "start": {"line": 1},
                                       "extra": {"message": "m", "severity": "ERROR", "fix": "True"}}]})
    assert sg["fix"] == "", sg

    import history
    import report_html
    with tempfile.TemporaryDirectory() as t:  # history: new/still-open/fixed/reopened across scans
        hp = Path(t) / "h.json"
        a1 = {**finding("semgrep", "xss", "high", "XSS"), "file": "a.ts", "line": 3, "status": "confirmed"}
        b1 = {**finding("semgrep", "sqli", "critical", "SQLi"), "file": "b.ts", "line": 9, "status": "confirmed"}
        combined, fx, ctr = history.reconcile({}, [dict(a1), dict(b1)], "full", None, "2026-01-01")
        assert {f["hist_status"] for f in combined} == {"new"} and combined[0]["did"] == "SEC-01" and combined[1]["did"] == "SEC-02" and not fx
        h1 = history.snapshot({}, combined, [], ctr, 1, "2026-01-01")
        history.save(hp, h1)

        # scan 2, full: a.ts still has the XSS, b.ts is clean now (fixed), a new finding appears in c.ts
        h1 = history.load(hp)
        c1 = {**finding("semgrep", "weak-crypto", "medium", "MD5"), "file": "c.ts", "line": 1, "status": "confirmed"}
        combined2, fx2, ctr2 = history.reconcile(h1, [dict(a1), dict(c1)], "full", None, "2026-01-08")
        assert [f["did"] for f in combined2 if f["hist_status"] == "open"] == ["SEC-01"], combined2  # a.ts kept its id
        assert [f["hist_status"] for f in combined2] == ["open", "new"] and combined2[1]["did"] == "SEC-03"  # counter not reused
        assert [f["did"] for f in fx2] == ["SEC-02"] and fx2[0]["status"] == "fixed" and fx2[0]["fixed_at"] == "2026-01-08"
        h2 = history.snapshot(h1["findings"], combined2, fx2, ctr2, 2, "2026-01-08")
        assert h2["findings"]["SEC-02"]["status"] == "fixed"  # kept, so a comeback is recognised

        # scan 3, diff that never touches b.ts: a prior Fixed finding there must not be reprocessed or relisted
        combined3, fx3, _ = history.reconcile(h2, [dict(a1)], "diff", ["a.ts"], "2026-01-09")
        assert not fx3 and {f["did"] for f in combined3} == {"SEC-01", "SEC-03"}, combined3  # a.ts reproduced, c.ts carried (out of scope); b.ts's fixed record untouched

        # scan 4, diff that doesn't touch a.ts: it must be carried forward (still reported), not silently dropped
        combined4, fx4, _ = history.reconcile(h2, [], "diff", ["z.ts"], "2026-01-10")
        assert not fx4 and {f["did"] for f in combined4} == {"SEC-01", "SEC-03"} and all(f["hist_status"] == "open" for f in combined4)

        # scan 5, diff that DOES touch a.ts and the XSS is gone there: that one finding is fixed
        combined5, fx5, _ = history.reconcile(h2, [], "diff", ["a.ts"], "2026-01-11")
        assert [f["did"] for f in fx5] == ["SEC-01"] and {f["did"] for f in combined5} == {"SEC-03"}  # c.ts carried, untouched

        # two findings with the same rule in one file keep their own ids, also when lines move and one is fixed
        o1 = {**finding("ai", "idor", "high", "Read any order"), "file": "o.ts", "line": 10, "status": "confirmed", "anchor": history.anchor("find(id)")}
        o2 = {**o1, "title": "Cancel any order", "line": 90, "anchor": history.anchor("cancel(id)")}
        both, _, ct = history.reconcile({}, [dict(o1), dict(o2)], "full", None, "2026-02-01")
        hh = history.snapshot({}, both, [], ct, 1, "2026-02-01")
        again, fxa, _ = history.reconcile(hh, [dict(o2), dict(o1)], "full", None, "2026-02-02")
        assert {f["title"]: f["did"] for f in again} == {"Read any order": "SEC-01", "Cancel any order": "SEC-02"} and not fxa, again
        moved, fxm, _ = history.reconcile(hh, [{**o2, "title": "Reworded", "line": 12}], "full", None, "2026-02-03")
        assert moved[0]["did"] == "SEC-02" and [f["did"] for f in fxm] == ["SEC-01"], (moved, fxm)
        old = {"findings": {history.key_of(v): v for v in h1["findings"].values()}, "counters": h1["counters"], "scans": 1}
        assert [f["did"] for f in history.reconcile(old, [dict(a1)], "full", None, "2026-01-08")[0]] == ["SEC-01"]  # older file format

        # Fixed only when the same check ran again on that file
        (Path(t) / "src").mkdir()
        (Path(t) / "src/o.ts").write_text("x\n")
        ai = {**finding("ai", "idor", "critical", "IDOR", "src/o.ts", 1), "status": "confirmed", "did": "SEC-01"}
        sast, leak = {**ai, "source": "semgrep", "rule": "xss"}, {**ai, "source": "gitleaks", "rule": "aws"}
        def again(rec, tools=(), rv=None, **m):
            meta = {"root": t, "mode": "full", "changedFiles": None, **m}
            return recheck_test({"meta": meta, "tools": list(tools)}, rv or {})(rec)
        read, ran = {"reviewed": ["src/o.ts"]}, [tool("semgrep", ".", "ran"), tool("gitleaks", ".", "ran")]
        assert again(ai, ran, read) and not again(ai, ran), "an AI finding needs a new AI review"
        assert not again(ai, ran, {"reviewed": ["other.ts"]}) and not again(ai, ran, read, ai={"focus": ["data"]})
        assert again(sast, ran) and not again(sast, []) and not again(sast, [tool("semgrep", ".", "failed")])
        assert not again(sast, ran, mode="diff", changedFiles=["z.ts"]) and again(sast, ran, mode="diff", changedFiles=["src/o.ts"])
        assert again(leak, ran) and not again(leak, ran, mode="diff", changedFiles=["src/o.ts"])  # still in git history
        assert again({**ai, "file": "deleted.ts", "anchor": "abc"}, []) and again({**sast, "file": "deleted.ts"}, [])
        assert not again({**ai, "file": "never-existed.ts"}, []) and again({**ai, "file": "never-existed.ts"}, [], read)
        assert not again({**leak, "file": "deleted.ts"}, [])
        wide = {**ai, "file": None}  # no file: Fixed only after a complete review of the whole project
        assert again(wide, [], read) and again(wide, [], read, ai={"focus": sorted(_ALL | {"compliance"})}) and not again(wide, [])
        assert not again(wide, [], read, mode="diff", changedFiles=["src/o.ts"])
        assert not again(wide, [], read, ai={"focus": ["data"]}) and not again(wide, [], read, ai={"unread": 3})
        assert again(ai, [], read, ai={"focus": sorted(_ALL | {"compliance"})}), "an extra area does not make a review narrower"
        wsv = {**ai, "source": "web-secure-verification", "rule": "nextjs:x"}
        assert not again(wsv, [tool("web-secure-verification", ".", "ran", skipped_rules=["nextjs"])])
        assert not again(wsv, [tool("web-secure-verification", ".", "ran"), tool("web-secure-verification", "src", "skipped")])
        npm = {**ai, "source": "osv-scanner", "rule": "left-pad", "file": "package-lock.json"}
        (Path(t) / "package-lock.json").write_text("{}")
        assert again(npm, [tool("osv-scanner", ".", "ran", lockfiles=["package-lock.json"])])
        assert again(npm, [tool("web-secure-verification", ".", "ran")]) and not again(npm, [tool("osv-scanner", ".", "ran")])
        one = history.snapshot({}, [{**ai, "id": "A001"}], [], {"security": 1}, 1, "2026-03-01")
        kept, fxk, _ = history.reconcile(one, [], "full", None, "2026-03-02", lambda r: False)
        assert not fxk and kept[0]["did"] == "SEC-01" and "id" not in kept[0] and kept[0]["carried"], kept
        assert history.reconcile(one, [], "full", None, "2026-03-02", lambda r: True, [dict(ai)])[:2] == ([], [])  # dismissed, not fixed

        # a dismissal removes only the finding it is about, not another one with the same rule in the same file
        real = {**ai, "title": "Read any order", "line": 10, "anchor": "aaa"}
        h_one = history.snapshot({}, [real], [], {"security": 1}, 1, "2026-03-01")
        def left(**k):
            return [f["did"] for f in history.reconcile(h_one, [], "full", None, "2026-03-02", lambda r: False, [{**real, **k}])[0]]
        assert left(title="Admin export", line=300, anchor="bbb") == ["SEC-01"] == left(title="Admin export", line=300, anchor=None)
        assert left(line=300, anchor="bbb") == ["SEC-01"], "same title elsewhere in the file is another place"
        assert left() == [] == left(title="Reworded", line=5) == left(anchor="bbb") == left(anchor=None)
        def after_recheck(rec, **k):  # the check ran again on the file
            return history.reconcile(history.snapshot({}, [rec], [], {"security": 1}, 1, "d"), [], "full", None, "d",
                                     lambda r: True, [{**rec, **k}])[:2]
        kept, fixed_ = after_recheck(real, line=300, anchor="bbb")
        assert not fixed_ and kept[0]["held"] and kept[0]["did"] == "SEC-01", "unsure: neither removed nor Fixed"
        for k in ({"title": "Reworded", "line": 5}, {"anchor": "bbb", "title": "Reworded"}, {}):
            assert after_recheck(real, **k) == ([], []), k
        assert after_recheck({**real, "anchor": None}, line=5) [1] == []

        (Path(t) / "src/s.py").write_text('PW = "one"\n')
        def shaped(text, line):
            (Path(t) / "src/s.py").write_text(text)
            f = {**finding("bandit", "B105", "low", "x", "src/s.py", line)}
            add_anchors(t, [f])
            return f.get("anchor")
        assert shaped('PW = "one"\n', 1) == shaped('import os\nPW = "two"\n', 2) == history.anchor("PW =")
        assert shaped('PW = "one"\nPW = "two"\n', 1) is None, "two lines of one shape: not identified"

        # a carried finding follows its code; when the code is gone, no other lines are shown for it
        (Path(t) / "src/m.ts").write_text("// a\n// b\ndb.query(q + input)\n")
        def carried(**k):
            f = {**ai, "file": "src/m.ts", "line": 1, "anchor": history.anchor("db.query(q + input)"), "carried": True, **k}
            relocate(t, [f])
            report_html.attach_evidence(t, [f])
            return f
        assert carried()["line"] == 3 and "db.query" in carried()["evidence"][0]["code"]
        for gone in (carried(anchor=history.anchor("removed()")), carried(anchor=None), carried(file="src/none.ts")):
            assert gone["moved_away"] and "evidence" not in gone, gone
        secret = carried(source="bandit", rule="B105", anchor=None)
        assert secret["moved_away"] and "evidence" not in secret
        assert "no code is shown" in render(scan, {"summary": {}}, [{**carried(anchor=None), "did": "SEC-01", "hist_status": "open"}])

        # an AI finding without a real location is never Confirmed
        def located(**k):
            f = {**ai, **k}
            check_locations(t, [f])
            return f["status"]
        assert located() == "confirmed" and located(file="nope.ts") == located(line=99) == located(file="../x.ts") == "suspicion"
        assert located(file=None, line=None) == "suspicion" and located(file=None, line=None, severity="low") == "confirmed"
        assert located(line=None) == "suspicion" and located(line=None, severity="medium") == "confirmed"
        assert located(category="compliance", file=None, line=None) == "confirmed"  # "no privacy policy" has no line
        assert [f["line"] for f in merge({"findings": []}, {"added": [{**ai, "line": "12-20"}, {**ai, "line": "x"}]})] in ([None, 12], [12, None])

        # b.ts's bug comes back: reopened, same id, not a new SEC-04
        combined6, fx6, _ = history.reconcile(h2, [dict(b1)], "full", None, "2026-01-20")
        assert combined6[0]["did"] == "SEC-02" and combined6[0]["hist_status"] == "reopened"

    # report() picks up `did`/`hist_status` already set by reconcile instead of renumbering, shows the
    # Since-last-scan line, the Fixed list, and a growing Audit ID
    scan2 = {**scan, "meta": {**scan["meta"], "project": "demo", "date": "2026-01-08T00:00:00"}}
    tracked = render(scan2, {"summary": {}}, [{**a1, "did": "SEC-01", "hist_status": "open"}], fixed=[{**b1, "did": "SEC-02", "fixed_at": "2026-01-08"}], scan_number=2)
    assert "Scan #2 for this project" in tracked and "1 fixed" in tracked and "id='f-SEC-01'" in tracked and "DEMO-20260108-02" in tracked
    newf = render(scan2, {"summary": {}}, [{**c1, "did": "SEC-03", "hist_status": "new"}], scan_number=2)
    assert "NEW</span>" in newf
    reopf = render(scan2, {"summary": {}}, [{**b1, "did": "SEC-02", "hist_status": "reopened"}], scan_number=2)
    assert "REOPENED</span>" in reopf
    untracked = render(scan2, {"summary": {}}, [dict(a1)])  # no history given at all: unchanged old behaviour
    assert "Scan #" not in untracked and "DEMO-20260108-01" in untracked and "id='f-SEC-01'" in untracked
    print("selftest ok")


def _fmt_date(d):
    try:
        return datetime.datetime.fromisoformat(d).strftime("%d/%m/%Y %I:%M %p" if len(d) > 10 else "%d/%m/%Y")
    except (ValueError, TypeError):
        return d


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--root", default=".")
    s.add_argument("--mode", choices=["diff", "full", "deps"], default="diff")
    s.add_argument("--base")
    s.add_argument("--types", help="comma list of sast,sca,secrets to run (default: all three; empty = none)")
    s.add_argument("--out")
    s.add_argument("--branch-name", help="branch shown in the report (scan.py checks out a detached copy)")
    s.add_argument("--changed-from", help="file listing the changed paths, one per line (instead of git diff)")
    r = sub.add_parser("report")
    r.add_argument("--dir", required=True)
    r.add_argument("--history", help="path to this project's history.json (scan.py passes one); without "
                   "it the report has no New/Still open/Fixed tracking and no Audit ID counter")
    sub.add_parser("selftest")
    a = ap.parse_args()
    {"scan": cmd_scan, "report": cmd_report, "selftest": cmd_selftest}[a.cmd](a)


if __name__ == "__main__":
    main()

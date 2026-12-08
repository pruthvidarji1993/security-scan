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
AI_ONLY = {"A01", "A04", "A07", "A08", "A10"}  # categories scanners barely cover; only the AI review reads the logic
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
MOBILE_AI_ONLY = {"M1", "M3", "M4", "M6"}  # scanners barely cover these; only the AI review reads the logic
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
    "iac-checks": "Checks Dockerfiles, docker-compose files, Kubernetes manifests and Terraform for risky configuration: "
                 "privileged containers, containers running as root, host namespace sharing, open security groups, "
                 "public storage and unencrypted data.",
    "python-tools": "Installs the Python-based scanners the first time they are needed.",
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
               "Fix in the next sprint."),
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
    "iac-checks": "Dockerfile, docker-compose, Kubernetes and Terraform misconfigurations (privileged containers, "
                  "open security groups, public storage) are not checked.",
}


def tool(name, project, status, note="", count=0):
    return {"tool": name, "project": project, "status": status, "note": note, "count": count}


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
                          "node_modules missing - JS code checks skipped (dependency CVEs come from the "
                          "lockfile via osv-scanner); install dependencies and re-run for full coverage"))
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
                      len(found)))
    return found


def scan_bandit(root, proj, changed, tools):
    targets = [root / proj]
    if changed is not None:
        prefix = "" if proj == "." else proj + "/"
        targets = [root / f for f in changed if f.endswith(".py") and f.startswith(prefix)]
        if not targets:
            tools.append(tool("bandit", proj, "skipped", "no changed Python files"))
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
    tools.append(tool("osv-scanner", ".", "ran", "; ".join(what), len(found)))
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


# ---- IaC / container config checks (Dockerfile, docker-compose, Kubernetes manifests, Terraform) --------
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

IAC_YAML_RULES = [  # (regex, title, severity, owasp, cwe, fix); Kubernetes manifests and docker-compose
    (r"(?m)^\s*privileged:\s*true\b", "Container runs in privileged mode", "critical", "A05", 250,
     "Remove `privileged: true`; grant only the specific Linux capabilities the container needs."),
    (r"(?m)^\s*allowPrivilegeEscalation:\s*true\b", "Container allows privilege escalation", "high", "A05", 269,
     "Set `allowPrivilegeEscalation: false`."),
    (r"(?m)^\s*hostNetwork:\s*true\b", "Pod shares the host's network namespace", "high", "A05", 668,
     "Remove `hostNetwork: true` unless the workload specifically needs host networking."),
    (r"(?m)^\s*hostPID:\s*true\b", "Pod shares the host's process namespace", "high", "A05", 668,
     "Remove `hostPID: true`."),
    (r"(?m)^\s*hostIPC:\s*true\b", "Pod shares the host's IPC namespace", "high", "A05", 668,
     "Remove `hostIPC: true`."),
    (r"(?m)^\s*runAsNonRoot:\s*false\b", "Container is explicitly allowed to run as root", "medium", "A05", 250,
     "Set `runAsNonRoot: true` and a non-root `runAsUser`."),
    (r"add:\s*\n(\s*-\s*\S+\s*\n)*\s*-\s*[\"']?(ALL|SYS_ADMIN|NET_ADMIN)[\"']?",
     "Container adds a dangerous Linux capability", "high", "A05", 250,
     "Drop ALL capabilities by default and add back only the specific ones the container needs."),
    (r"(?m)^\s*image:\s*[\"']?\S+:latest[\"']?\s*$", "Container image pinned to the `latest` tag", "low", "A06", 1104,
     "Pin the image to a specific version or digest."),
    (r"(?im)^\s*-?\s*name:\s*[\"']?\w*(password|secret|token|api[_-]?key)\w*[\"']?\s*\n\s*value:\s*[\"']?\S",
     "Possible secret set as a plaintext env value", "medium", "A02", 798,
     "Use `valueFrom.secretKeyRef` and a Kubernetes Secret instead of a literal value."),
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
    found, seen = [], {"dockerfile": 0, "manifest": 0, "terraform": 0}
    skip = SKIP_DIRS | SKIP_SCAN_DIRS
    dockerfile_seen, compose_refs = set(), set()
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            is_dockerfile, is_compose = DOCKERFILE_RX.search(f), COMPOSE_RX.search(f)
            is_yaml = f.lower().endswith((".yaml", ".yml")) and not is_compose
            is_tf = f.endswith(".tf")
            if not (is_dockerfile or is_compose or is_yaml or is_tf):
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
            elif is_compose or (is_yaml and "apiVersion:" in text and "kind:" in text):
                seen["manifest"] += 1
                for rx, title, sev, ow, cwe, fix in IAC_YAML_RULES:
                    for m in re.finditer(rx, text):
                        found.append(finding(name, title, sev, title, rel, text[:m.start()].count("\n") + 1,
                                             m.group(0).strip()[:200], fix, ow, cwe))
                if is_compose:  # `dockerfile: web.docker` points at a build file that may not match any naming pattern above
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
        tools.append(tool(name, ".", "skipped", "no Dockerfile, docker-compose, Kubernetes manifest or Terraform file found"))
        return []
    tools.append(tool(name, ".", "ran",
                      f"{seen['dockerfile']} Dockerfile(s), {seen['manifest']} manifest(s), {seen['terraform']} Terraform file(s)",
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
            tools.append(tool("semgrep", ".", "skipped", "no changed files"))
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
    is_git = run(["git", "rev-parse", "--is-inside-work-tree"], cwd=root)[0] == 0
    if is_git:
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
    npm_locks = sorted({lf for p in projects if "node" in p["stacks"] and not (root / p["path"] / "node_modules").is_dir()
                        for lf in [node_lockfile(root, p["path"])] if lf})
    if (stacks & OSV_STACKS or npm_locks) and "sca" in want:
        found += guarded("osv-scanner", ".", tools, scan_osv, root, tools, bool(stacks & OSV_STACKS), npm_locks)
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
    branch = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root)[1].strip() if is_git else ""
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

def merge(scan, review):
    verdicts, rules = review.get("verdicts", {}), review.get("rules", {})
    findings = []
    added = [{"id": f"A{n:03d}", "status": "confirmed", **finding("ai", "", "medium", ""), **x}
             for n, x in enumerate(review.get("added", []), 1)]
    for f in scan["findings"] + added:
        v = verdicts.get(f.get("id")) or rules.get(f"{f['source']}:{f['rule']}") or {}
        f = {**f, "status": v.get("status", f.get("status", "unverified")), "note": v.get("note", f.get("note", ""))}
        if v.get("severity") in SEVERITIES:
            f["severity"] = v["severity"]
        f.update({k: v[k] for k in ("title", "fix", "trace", "exploit") if v.get(k)})  # readable wording for raw scanner output
        findings.append(f)
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f.get("file") or "", f.get("line") or 0))
    return findings


SERVER_STACKS = {"node-api", "next", "django", "flask", "fastapi", "php", "jvm"}  # stacks that expose routes


def coverage_gaps(meta, review):
    """Why a clean-looking report must not be read as 'secure': what the review did not cover."""
    if not review:
        return ["AI code review did not run, so this report is automated rules only. Access control, IDOR, CSRF, session and SSRF "
                "flaws were not reviewed, and scanners miss most of them. Do not read the absence of findings as 'secure'."]
    if meta["mode"] != "deps" and SERVER_STACKS & set(meta["stacks"]) and not review.get("routes"):
        return ["The review gave no route inventory for a project that serves routes, so which endpoints lack authentication "
                "or ownership checks was not established. Treat access control as unreviewed."]
    return []


def rating(shown, reviewed=True):
    sec = [f for f in shown if f.get("category", "security") == "security" and f["status"] == "confirmed"]
    for sev, label in (("critical", "Critical"), ("high", "High"), ("medium", "Moderate"), ("low", "Low")):
        if any(f["severity"] == sev for f in sec):
            return label
    return "No confirmed issues" if reviewed else "Not assessed"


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


def render(scan, review, findings):
    e = lambda s: html.escape(str(s if s is not None else ""))
    meta, summary = scan["meta"], review.get("summary", {})
    shown = [f for f in findings if f["status"] != "false-positive"]
    security = [f for f in shown if f.get("category", "security") == "security"]
    other = [f for f in shown if f.get("category", "security") != "security"]
    risk = rating(shown, bool(review))
    gaps = "".join(f"<p>{e(g)}</p>" for g in coverage_gaps(meta, review))
    logo = logo_uri()
    scope_text = e(f"Changes against {meta['base']} ({len(meta['changedFiles'] or [])} files)" if meta["mode"] == "diff"
                   else "Whole repository" if meta["mode"] == "full" else "Dependencies only")
    sev_rows = "".join(
        f"<tr class='sevrow sev-{k}'><td><span class='pill sev-{k}'>{k}</span></td>"
        f"<td class='count'>{sum(f['severity'] == k for f in security)}</td><td>{e(m)}</td><td>{e(c)}</td></tr>"
        for k, (m, c, a) in SEVERITY_MEANING.items())
    info_rows = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in (
        ("Project", e(meta["project"])),
        ("Tech stack", e(", ".join(meta["stacks"]) or "not detected")),
        ("Branch reviewed", e((meta.get("branch") or "not a git repository") + (f" @ {meta['commit']}" if meta.get("commit") else ""))),
        ("Scope", scope_text),
        ("Scan options", e(scan_options(meta))),
        ("Date", e(_fmt_date(meta["date"])))))
    paras = lambda t: "".join(f"<p>{e(p)}</p>" for p in str(t or "").split("\n\n") if p.strip())
    owasp_rows = "".join(
        f"<tr><td>{k}</td><td>{v}</td><td>{n or ('-' if review or k not in AI_ONLY else 'not checked (AI review did not run)')}</td></tr>"
        for k, v in OWASP.items() for n in [sum(f.get("owasp") == k for f in security)])
    unmapped = sum(not f.get("owasp") for f in security)
    mroots = mobile_roots(meta.get("projects", []))
    in_mobile = lambda f: f.get("mobile") in MOBILE or any(
        d == "." or (f.get("file") or "").startswith(d + "/") or f.get("file") == d for d in mroots)
    mobile_sec = [f for f in security if in_mobile(f)]
    mobile_rows = "".join(
        f"<tr><td>{k}</td><td>{v}</td><td>{n or ('-' if review or k not in MOBILE_AI_ONLY else 'not checked (AI review did not run)')}</td></tr>"
        for k, v in MOBILE.items() for n in [sum(mobile_category(f) == k for f in mobile_sec)])
    mobile_html = (f'<h2>OWASP Mobile Top 10 (2024) coverage</h2><p class="muted">Mobile app detected. Includes rooted-device and '
                   f'jailbreak detection (M7).</p><div class="tablewrap"><table><tr><th>ID</th><th>Category</th><th>Findings</th></tr>{mobile_rows}</table></div>'
                   f'<p class="muted">{sum(mobile_category(f) is None for f in mobile_sec)} mobile finding(s) not mapped to a category. '
                   f'A category with no findings was checked but is not proven secure.</p>') if mroots else ""
    def tool_note(t):
        if t["status"] not in ("skipped", "failed"):
            return e(t["note"])
        return (f"<b>Why:</b> {e(t['note'] or 'no reason recorded')}<br><b>Not covered:</b> "
                f"{e(SKIP_IMPACT.get(t['tool'], 'The checks this tool performs were not run.'))}")
    tool_rows = "".join(f"<tr><td>{e(t['tool'])}<br><small class='muted'>{e(TOOL_DESC.get(t['tool'], ''))}</small></td>"
                        f"<td>{e(t['project'])}</td>"
                        f"<td class='st-{e(t['status'])}'>{e(t['status'])}</td><td>{t['count']}</td>"
                        f"<td>{tool_note(t)}</td></tr>" for t in scan["tools"])
    not_run = [t for t in scan["tools"] if t["status"] in ("skipped", "failed")]
    not_run_html = (f"<p class='warn'><b>{len(not_run)} check(s) did not run</b> ({e(', '.join(sorted({t['tool'] for t in not_run})))}). "
                    "Their areas are not proven secure; the reason and what is missing are in the table.</p>") if not_run else ""
    loc = lambda f: f"{f['file']}:{f['line']}" if f.get("file") and f.get("line") else (f.get("file") or "whole project (no single file)")

    def cards(items):
        groups = {}  # same issue in several places -> one card with a list of locations
        for f in items:
            groups.setdefault((f["source"], f.get("rule") or f["title"], f["severity"], f["status"]), []).append(f)
        out = []
        for g in groups.values():
            f = g[0]
            where = (f"<p class='loc'><code>{e(loc(f))}</code> · " if len(g) == 1 else
                     f"<p class='loc'><b>{len(g)} locations</b> · ")
            where += (f"{e(f['source'])} · {e(f.get('owasp') or 'unmapped')}{' · Mobile ' + mobile_category(f) if mobile_category(f) and in_mobile(f) else ''}"
                      f"{' · ' + e(f['cwe']) if f.get('cwe') else ''} · {e(f.get('id', ''))}</p>")
            sub = "" if len(g) == 1 else f"<details><summary>Show {len(g)} locations</summary><ul>" + "".join(
                f"<li><code>{e(loc(x))}</code> <span class='muted'>{e(x.get('id', ''))}</span>"
                f"{' - ' + e(x['note']) if x.get('note') and x['note'] != f.get('note') else ''}"
                f"{'<br><small class=muted>' + e(x['detail'][:160]) + '</small>' if x.get('detail') and not x.get('line') else ''}</li>"
                for x in g) + "</ul></details>"
            out.append(
                f"<article class='finding sev-{f['severity']}'><header><span class='sev'>{f['severity']}</span>"
                f"<h4>{e(f['title'])}{f' ({len(g)})' if len(g) > 1 else ''}</h4>"
                f"<span class='status st-{e(f['status'])}'>{e(f['status'])}</span></header>{where}{sub}"
                f"{'<p>' + e(f['detail']) + '</p>' if f.get('detail') and len(g) == 1 else ''}"
                f"{'<p><b>Reviewer:</b> ' + e(f['note']) + '</p>' if f.get('note') else ''}"
                f"{'<p><b>Attack path:</b> ' + e(f['trace']) + '</p>' if f.get('trace') and len(g) == 1 else ''}"
                f"{'<p><b>Example request:</b> <code>' + e(f['exploit']) + '</code></p>' if f.get('exploit') and len(g) == 1 else ''}"
                f"{'<p><b>Fix:</b> ' + e(f['fix']) + '</p>' if f.get('fix') else ''}</article>")
        return "".join(out) or "<p class='muted'>None.</p>"

    routes = review.get("routes") or []
    open_write = lambda r: r.get("auth", "none") == "none" and r.get("method", "GET").upper() not in ("GET", "HEAD", "OPTIONS")
    route_html = ("<h2>Route inventory</h2><p class='muted'>" + f"{len(routes)} route(s) found; {sum(map(open_write, routes))} "
                  "write route(s) with no authentication (marked). A route not listed here was not found by the review.</p>"
                  "<div class='tablewrap'><table><tr><th>Route</th><th>Auth</th><th>Where</th><th>Note</th></tr>" + "".join(
                      f"<tr><td><b>{e(r.get('method', '?'))}</b> {e(r.get('path', ''))}</td>"
                      f"<td class='{'st-failed' if open_write(r) else ''}'>{e(r.get('auth', 'none'))}</td>"
                      f"<td><code>{e(r.get('file', ''))}{':' + e(r['line']) if r.get('line') else ''}</code></td><td>{e(r.get('note', ''))}</td></tr>"
                      for r in routes) + "</table></div>") if routes else ""
    def fix_now(items):
        grouped = {}
        for f in items:
            if f.get("category", "security") == "security" and f["severity"] in ("critical", "high") and f["status"] == "confirmed":
                grouped.setdefault(f.get("rule") or f["title"], []).append(f)
        out = []
        for g in grouped.values():
            f, places = g[0], sorted({loc(x) for x in g})
            d = f.get("detail") or ""
            how = f.get("fix") or ("" if f["title"][:40] == d[:40] else d[:160])
            out.append(f"<li><span class='pill sev-{f['severity']}'>{f['severity']}</span> <b>{e(f['title'].split('. ')[0][:110])}</b>"
                       f"{' · ' + str(len(g)) + ' places' if len(g) > 1 else ''}"
                       f"{'<br><small>' + e(how) + '</small>' if how else ''}"
                       f"<br><small class='muted'><code>{e(', '.join(places[:4]))}</code>{' +' + str(len(places) - 4) + ' more' if len(places) > 4 else ''}</small></li>")
        return "<ul class='todo'>" + "".join(out) + "</ul>" if out else "<p class='muted'>No confirmed critical or high findings.</p>"
    triage_html = "<h2>Fix now</h2>" + fix_now(shown)
    fp = sum(f["status"] == "false-positive" for f in findings)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Security Review - {e(meta['project'])}</title>
<style>
:root{{--bg:#f3f5f8;--panel:#fff;--fg:#17202b;--muted:#617080;--line:#e3e8ee;--card:#f8fafc;--crit:#c0262d;--high:#d9480f;--med:#b7791f;--low:#2b6cb0;--ok:#1a7f37;--accent:#2f6fed;
--crit-bg:#fdeceb;--high-bg:#fff1e8;--med-bg:#fff8e6;--low-bg:#ebf3fd}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0d1117;--panel:#161b22;--fg:#e6edf3;--muted:#8b98a7;--line:#2a313a;--card:#1c222b;--crit:#ff7b72;--high:#ffa657;--med:#e3b341;--low:#79c0ff;--ok:#56d364;
--crit-bg:#2d1618;--high-bg:#2d2012;--med-bg:#2a2410;--low-bg:#12233a}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}}
.top{{background:#000;color:#fff}}.top>div{{max-width:1040px;margin:0 auto;padding:20px 24px;display:flex;align-items:center;gap:24px}}.top .btn{{margin-left:auto;background:var(--accent);color:#fff;border:0;border-radius:8px;padding:9px 16px;font:600 14px inherit;font-family:inherit;cursor:pointer}}.top .btn:hover{{filter:brightness(1.1)}}
.top img{{height:76px;display:block}}.top h1{{margin:0;font-size:24px;font-weight:650;letter-spacing:.2px}}.top p{{margin:2px 0 0;color:#9fb0c3;font-size:13px}}
.top .t{{border-left:1px solid #2a2f36;padding-left:20px}}
main{{max-width:1040px;margin:0 auto;padding:24px 24px 64px}}
section{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px 24px;margin:16px 0;box-shadow:0 1px 2px rgba(16,24,40,.04)}}
h2{{margin:0 0 14px;font-size:13px;letter-spacing:.8px;text-transform:uppercase;color:var(--muted);font-weight:700}}
.muted,.loc{{color:var(--muted)}}.hero{{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}}
.risk{{padding:6px 16px;border-radius:999px;font-weight:700;border:1px solid var(--line);background:var(--card)}}
.risk.r-Critical{{color:var(--crit);background:var(--crit-bg);border-color:var(--crit)}}.risk.r-High{{color:var(--high);background:var(--high-bg);border-color:var(--high)}}
.risk.r-Moderate{{color:var(--med);background:var(--med-bg);border-color:var(--med)}}.risk.r-Low{{color:var(--low);background:var(--low-bg);border-color:var(--low)}}
table{{width:100%;border-collapse:collapse;font-size:14px}}th{{text-align:left;padding:8px 10px;font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);border-bottom:1px solid var(--line)}}
td{{padding:10px;border-bottom:1px solid var(--line);vertical-align:top}}tr:last-child td{{border-bottom:0}}.tablewrap{{overflow-x:auto}}
table.info th{{width:150px;text-transform:none;letter-spacing:0;font-size:14px;border-bottom:0}}
.pill{{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.4px}}
.pill.sev-critical{{background:var(--crit);color:#fff}}.pill.sev-high{{background:var(--high);color:#fff}}.pill.sev-medium{{background:var(--med);color:#fff}}.pill.sev-low,.pill.sev-info{{background:var(--low);color:#fff}}
.sevrow.sev-critical{{background:var(--crit-bg)}}.sevrow.sev-high{{background:var(--high-bg)}}.sevrow.sev-medium{{background:var(--med-bg)}}.sevrow.sev-low{{background:var(--low-bg)}}
.sevrow td:first-child{{border-left:4px solid}}.sevrow.sev-critical td:first-child{{border-color:var(--crit)}}.sevrow.sev-high td:first-child{{border-color:var(--high)}}
.sevrow.sev-medium td:first-child{{border-color:var(--med)}}.sevrow.sev-low td:first-child{{border-color:var(--low)}}.count{{font-size:20px;font-weight:700;width:70px}}
.finding{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--muted);border-radius:8px;padding:12px 16px;margin:12px 0}}
.finding header{{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}}.finding h4{{margin:0;flex:1;font-size:15px}}.finding p{{margin:6px 0;overflow-wrap:anywhere}}
.sev{{text-transform:uppercase;font-size:12px;font-weight:700}}.status{{font-size:12px;color:var(--muted)}}
.finding.sev-critical{{border-left-color:var(--crit)}}.finding.sev-critical .sev{{color:var(--crit)}}.finding.sev-high{{border-left-color:var(--high)}}.finding.sev-high .sev{{color:var(--high)}}
.finding.sev-medium{{border-left-color:var(--med)}}.finding.sev-medium .sev{{color:var(--med)}}.finding.sev-low,.finding.sev-info{{border-left-color:var(--low)}}.finding.sev-low .sev{{color:var(--low)}}
.st-skipped{{color:var(--med)}}.warn{{background:var(--med-bg);border:1px solid var(--med);border-radius:8px;padding:8px 12px}}
.todo{{list-style:none;padding:0;margin:0}}.todo li{{padding:12px 0;border-bottom:1px solid var(--line)}}.todo li:last-child{{border-bottom:0}}
details{{margin:8px 0}}summary{{cursor:pointer}}.st-ran,.st-confirmed{{color:var(--ok)}}.st-failed{{color:var(--crit)}}code{{font-size:13px}}
@page{{size:A4;margin:12mm}}
@media print{{:root{{--bg:#fff;--panel:#fff;--fg:#17202b;--muted:#617080;--line:#e3e8ee;--card:#f8fafc;--crit:#c0262d;--high:#d9480f;--med:#b7791f;--low:#2b6cb0;--ok:#1a7f37;--crit-bg:#fdeceb;--high-bg:#fff1e8;--med-bg:#fff8e6;--low-bg:#ebf3fd}}
*{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}.noprint{{display:none!important}}main{{padding:8px 0}}section{{box-shadow:none}}.finding,tr,li{{break-inside:avoid}}h2{{break-after:avoid}}}}
</style></head><body>
<header class="top"><div>{f'<img src="{logo}" alt="Zignuts Technolab">' if logo else ''}<span class="t"><h1>Code Security Review Report</h1><p><b>Prepared by: Zignuts Security Intelligence</b></p></span><button class="btn noprint" onclick="window.print()">Export as PDF</button></div></header>
<main>
<section><div class="hero"><h2 style="margin:0">Project overview: {e(meta['project'])}{f" ({e(', '.join(meta['stacks']))})" if meta['stacks'] else ''}</h2><span class="risk r-{e(risk.split()[0])}">Overall risk: {e(risk)}</span></div>
<div class="tablewrap"><table class="info">{info_rows}</table></div></section>
{f'<section style="border-left:4px solid var(--high)"><h2>Coverage warning</h2>{gaps}</section>' if gaps else ''}
<section><h2>Findings by severity</h2>
<div class="tablewrap"><table><tr><th>Severity</th><th>Count</th><th>What it means</th><th>What is counted here</th></tr>{sev_rows}</table></div>
<p class="muted">Counts exclude dismissed false positives and compliance/quality notes.</p></section>
<section><h2>Executive summary</h2>{paras(summary.get('executive')) or '<p class="muted">Not written.</p>'}</section>
<section><h2>OWASP Top 10 (2021) coverage</h2><div class="tablewrap"><table><tr><th>ID</th><th>Category</th><th>Findings</th></tr>{owasp_rows}</table></div>
<p class="muted">{unmapped} finding(s) not mapped to a category. A category with no findings was checked but is not proven secure; see the checks below.</p></section>
{'<section>' + mobile_html + '</section>' if mobile_html else ''}
{'<section>' + route_html + '</section>' if route_html else ''}
<section><h2>Findings</h2>{cards(security)}</section>
{'<section><h2>Compliance and quality</h2>' + cards(other) + '</section>' if other else ''}
<section><h2>Checks run</h2>{not_run_html}<div class="tablewrap"><table><tr><th>Tool</th><th>Project</th><th>Status</th><th>Raw</th><th>Notes</th></tr>{tool_rows}
<tr><td>AI code review</td><td>.</td><td class="st-{'ran' if review else 'skipped'}">{'ran' if review else 'skipped'}</td><td>{len(review.get('added', []))}</td><td>{'Access control, session, injection, SSRF/CSRF, platform checks the scanners cannot see' if review else 'Did not run (disabled, no source code in scope, or it failed). Access control, CSRF, session and SSRF were NOT checked: scanners cannot see them.'}</td></tr></table></div></section>
<section>{triage_html}</section>
<section><h2>Scope and limitations</h2>{paras(summary.get('scope'))}{paras(summary.get('limitations'))}
<p class="muted">Static code review: the application was not run, so nothing here was tested against a live system (no runtime or network testing).</p>
<p class="muted">{fp} scanner result(s) were reviewed and dismissed as false positives.{f" {meta['outOfScope']} pre-existing result(s) outside the changed files are excluded." if meta['outOfScope'] else ''}
Unverified findings were not individually confirmed by a reviewer.</p></section>
</main></body></html>"""


# Matched against rule ids only: titles like "token stored in localStorage" are not about a literal secret.
# Words that name a secret rather than being one. Redacting them blanks ordinary report text
# ("Possible hardcoded [redacted]"), and a value that is just the word "password" gives nothing away.
GENERIC_WORDS = {"password", "passwd", "pass", "secret", "token", "key", "apikey", "api_key", "username",
                 "credential", "credentials", "changeme", "example", "placeholder"}
SECRET_HINT = re.compile(r"secret|password|passwd|credential|api.?key|private.?key|hard.?code|B10[567]", re.I)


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
                   if not v.startswith(("/", ".", "http")) and v.lower() not in GENERIC_WORDS}
    return values


def secret_literals_for(line):
    """secret_literals for one source line (used by the self-test)."""
    with tempfile.TemporaryDirectory() as t:
        Path(t, "a.py").write_text(line + "\n")
        return secret_literals(t, [{**finding("bandit", "B105", "low", "x"), "file": "a.py", "line": 1}])


def redact(value, secrets):
    if isinstance(value, dict):
        return {k: redact(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, secrets) for v in value]
    if isinstance(value, str):
        for s in sorted(secrets, key=len, reverse=True):
            value = re.sub(rf"(?<!\w){re.escape(s)}(?!\w)", "[redacted]", value)
    return value


def cmd_report(a):
    d = Path(a.dir).resolve()
    scan = json.loads((d / "scan.json").read_text())
    review = json.loads((d / "review.json").read_text()) if (d / "review.json").exists() else {}
    merged = merge(scan, review)  # fills defaults such as source="ai" on findings the review added
    secrets = secret_literals(scan["meta"]["root"], merged)
    review = redact(review, secrets)
    findings = redact(merged, secrets)
    (d / "report.html").write_text(render(scan, review, findings), encoding="utf-8")
    shown = [f for f in findings if f["status"] in ("confirmed", "suspicion", "unverified")
             and f.get("category", "security") == "security"]
    print(f"report: {d / 'report.html'}\noverall risk: {rating(findings, bool(review))}")
    for g in coverage_gaps(scan["meta"], review):
        print(f"WARNING: {g}")
    for f in shown[:60]:
        loc = f"{f['file']}:{f['line']}" if f.get("file") and f.get("line") else (f.get("file") or "whole project (no single file)")
        tag = "" if f["status"] == "confirmed" else f" ({f['status']})"
        print(f"[{f['severity'].upper()}]{tag} {loc} - {f['title']} - {f.get('fix') or ''}"[:300])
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
        assert "OWASP Mobile Top 10 (2024)" in page and "Insufficient Binary Protections" in page and "Mobile M7" in page
        scan["meta"]["projects"] = [p for p in projs if p["path"] == "api"]
        assert "OWASP Mobile Top 10" not in render({**scan, "findings": []}, {}, []), "web-only repo must not get the mobile section"

    with tempfile.TemporaryDirectory() as t:  # IaC checks: Dockerfile, docker-compose, Kubernetes manifest, Terraform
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
        (ir / "k8s/deploy.yaml").write_text(
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      hostNetwork: true\n"
            "      containers:\n        - name: app\n          securityContext:\n            allowPrivilegeEscalation: true\n"
            "            runAsNonRoot: false\n          env:\n            - name: DB_PASSWORD\n              value: hunter22\n")
        (ir / "not-k8s.yaml").write_text("privileged: true\nname: x\n")  # no apiVersion/kind: not a manifest, ignored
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
        for title in ("Pod shares the host's network namespace", "Container allows privilege escalation",
                      "Container is explicitly allowed to run as root", "Possible secret set as a plaintext env value"):
            assert (title, "k8s/deploy.yaml") in titles, title
        assert not any(f["file"] == "not-k8s.yaml" for f in got)
        for title in ("Security group rule open to the entire internet (0.0.0.0/0)", "Storage bucket ACL allows public access",
                      "Database instance is publicly accessible", "Storage is not encrypted at rest",
                      "Cloud provider credentials hardcoded in Terraform"):
            assert (title, "main.tf") in titles, title
        assert tl[0]["tool"] == "iac-checks" and "5 Dockerfile(s), 2 manifest(s), 1 Terraform file(s)" in tl[0]["note"]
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
    assert "Route inventory" in ex and "1 write route(s) with no authentication" in ex and "Attack path" in ex and "GET /api/orders/2" in ex
    assert "Branch reviewed" in page and "Tech stack" in page and "What it means" in page
    assert "Scan options" in page and "mode: full" in page
    assert "base: origin/x (--base)" in scan_options({"mode": "diff", "base": "origin/x", "options": {"mode": "diff", "base": "origin/x", "types": "sast"}})
    assert "<h2>Fix now</h2>" in ex and "Fix soon" not in ex and "Action</th>" not in ex and "Code Security Review Report" in ex and "window.print()" in ex and "<b>Prepared by: Zignuts Security Intelligence</b>" in ex and "Project overview: " in ex and "data:image/png" in ex
    skipped = render({**scan, "tools": [tool("osv-scanner", ".", "skipped", "no lockfile")]}, {}, [])
    assert "Why:</b> no lockfile" in skipped and "Not covered:" in skipped and "1 check(s) did not run" in skipped
    grouped = render(scan, {}, rep)
    assert grouped.count("<article") == 1 and "2 locations" in grouped and "a2.js:2" in grouped
    assert "NOT checked" in grouped and "not checked (AI review did not run)" in grouped
    assert "Coverage warning" in grouped and "Overall risk: Not assessed" in render(scan, {}, [])  # no review: never "No confirmed issues"
    assert "Overall risk: No confirmed issues" in render(scan, {"summary": {}}, []) and "Coverage warning" not in render({**scan, "meta": {**scan["meta"], "stacks": ["python"]}}, {"summary": {}}, [])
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
    print("selftest ok")


def _fmt_date(d):
    try:
        return datetime.datetime.fromisoformat(d).strftime("%d/%m/%Y %I:%M %p")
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
    s.add_argument("--changed-from", help="file listing the changed paths, one per line (instead of git diff)")
    r = sub.add_parser("report")
    r.add_argument("--dir", required=True)
    sub.add_parser("selftest")
    a = ap.parse_args()
    {"scan": cmd_scan, "report": cmd_report, "selftest": cmd_selftest}[a.cmd](a)


if __name__ == "__main__":
    main()

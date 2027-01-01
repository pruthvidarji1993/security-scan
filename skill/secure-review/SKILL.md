---
name: secure-review
description: Standalone security review for any repository. Detects the stack (Next.js, React, Node API, Python with Django/Flask/FastAPI, PHP, React Native, Flutter, native Android, Java/Kotlin services, native iOS, Docker), installs pinned scanners on first use, runs them, adds an AI review of what scanners cannot see (access control, IDOR, mass assignment, session, SSRF, CSRF, file upload, injection, migrations, N+1, API versioning, platform risks), verifies every finding, and writes a developer findings list plus a self-contained HTML client report mapped to OWASP Top 10:2025, API Top 10 and LLM Top 10. Run manually with /secure-review [diff|full|deps] [--base <ref>].
argument-hint: '[diff|full|deps] [--base <ref>]'
disable-model-invocation: true
---

# Secure Review

Standalone: not part of any other review or pipeline. Copy this folder into any
repo's `.claude/skills/` and run `/secure-review`.

Arguments: `$ARGUMENTS`

| Mode             | Scope                                          | Use                         |
| ---------------- | ---------------------------------------------- | --------------------------- |
| `diff` (default) | Files changed vs base + uncommitted, secrets in commits since base, deps if a manifest changed | Before opening a PR |
| `full`           | Whole repo, secrets across full git history    | Audit, client deliverable   |
| `deps`           | Dependencies, licenses, supply chain only      | After a dependency change   |

`--base <ref>` overrides the diff base; otherwise the closest of
`origin/develop`, `origin/main`, `origin/master` is used.

## Requirements

- `python3` 3.10+ and `git`. Node.js 18+ with `npx` for JS/TS projects.
- Network on first run. Tools install **once, outside the project**, into
  `~/.cache/secure-review` (override with `SECURE_REVIEW_HOME`):
  pip-audit, bandit and semgrep in a private venv; gitleaks from `PATH` if it
  is 8.19+, else the release binary (SHA-256 checked against the release
  checksums), else `brew install gitleaks` when GitHub downloads are blocked;
  osv-scanner the same way, only when a PHP (`composer.lock`) or iOS
  CocoaPods, Maven or Gradle project is detected, or a JS project has a lockfile but no `node_modules`. `web-secure-verification`
  runs through `npx` at a pinned version. `supply-chain` is built in (no install): it flags
  unpinned or URL dependencies, a missing lockfile, install-time scripts and pip
  `--extra-index-url`. Nothing is added to the project's `package.json`, requirements or lockfiles.
- Reports go to `<repo>/.secure-review/<timestamp>/`, kept out of git through
  `.git/info/exclude` (local only - the project's `.gitignore` is not touched).

The runner is `scripts/secure_review.py` in this skill's base directory (shown
when the skill loads). Below it is written `$SR`.

## 1. Scan

```bash
python3 "$SR" scan --mode <mode> [--base <ref>]
```

Run it in the background for `full` on a large repo; the first run also
installs tools (a few minutes, mostly semgrep). It prints the output
directory, the detected stacks, each tool's status and raw counts. Read
`<out>/scan.json` only as needed - it can be large.

The scan never aborts on one broken tool: a tool that cannot install or crashes shows as `failed` or
`skipped` with its reason, the rest still run, and unknown stacks fall back to semgrep's OWASP rules and
gitleaks. List every `failed`/`skipped` tool under `limitations`.

If a JS project shows `node_modules missing`, **do not install dependencies
yourself** - install scripts run arbitrary code. With a lockfile, osv-scanner still
reads its dependency CVEs; without one they are **not checked at all** (the tool
list shows `osv-scanner skipped`). The JS code checks do not run either way. Tell the
developer which of the two it is, and list it under limitations.

## 2. AI review - what scanners miss

**First, describe the business.** Write `<out>/review.json` containing `{"profile": {...}}`, in the JSON shape
shown by `PROMPT` in `scripts/business.py` (use the shape and its rules; its "reply with ONLY this JSON" line is for
the unattended runner). Add the other keys to the same file later.

Load only the checklists for the detected stacks (`references/` next to this
file):

| Stack in `scan.json`                     | Checklist                        |
| ---------------------------------------- | -------------------------------- |
| always                                   | `references/general.md`          |
| always                                   | `references/business-logic.md`   |
| always                                   | `references/quality.md`          |
| `vue`, `nuxt`                            | `references/vue.md`              |
| `angular`                                | `references/angular.md`          |
| any of: an ORM or database client is imported, SQL is run, or there are models or migrations | `references/database.md` |
| `react` (any React app, also loaded for Next.js) | `references/react.md` |
| `next`                                   | `references/nextjs.md`           |
| `node-api`, `next` (route handlers, server actions); a bare `node` (no server framework found) does not load it | `references/node-api.md` |
| `python` (also loaded with any framework) | `references/python.md` |
| `django`                                 | `references/django.md`           |
| `flask`                                  | `references/flask.md`            |
| `fastapi`                                | `references/fastapi.md`          |
| `react-native`, `ios` | `references/mobile-desktop.md` |
| `flutter`                                | `references/flutter.md`          |
| `android` (native Android, also `android/` of React Native and Flutter) | `references/android.md` |
| `jvm` (Java / Kotlin service)            | `references/jvm.md`              |
| `php`                                    | `references/php.md`              |

No stack detected, or a stack not listed: still apply `general.md` - semgrep's
OWASP rules and gitleaks run on any language. Say in `limitations` which
stack-specific checks were not available.

- Also read the project's route files, migrations and test/fixture folders
  (secrets in tests, route inventory, migration quality, N+1) - scanners do not
  cover them, and they are not always in the diff for `full`.
- **Given a file list** (the unattended runner passes one per pass): read every
  file on it in full and apply the checklists to each - a file-by-file review,
  not an overview. List the files you read in full in `reviewed`.
- **`diff`**: read every changed file in full (not just hunks), and follow
  changed server code to its callers and the data it touches. Apply the
  loaded checklists.
- **`full`**: on a small repo (roughly under 50 source files) review it yourself in one pass; otherwise fan out read-only subagents in parallel, one per loaded
  checklist (split `general.md` from the stack lists). Give each the checklist
  path, the project paths from `scan.json`, and this contract: return at most
  15 findings, each with `file:line`, the concrete input or state that exploits
  it, and severity. Read entry points first (routes, API handlers, middleware,
  auth, config) - do not read the whole repo.

**Compliance, after the code review.** Run
`python3 <skill dir>/scripts/compliance.py <out>/review.json`. It adds the repo's `.security-scan.json` (if any) to
the profile and prints the rules and checks that apply. Follow `references/compliance.md` and put its JSON under
`"compliance"`. Answer every printed id; if none is answered the report says compliance was not assessed.

## 3. Verify - every finding, before it is reported

A review that cries wolf gets ignored, and then the real finding gets ignored
with it.

- **Critical and high**: open the file, confirm the line, and construct the
  exploit - who sends what, and what they get. If you cannot, it is a
  `suspicion` or a `false-positive`, not `confirmed`.
- **Real locations only**: `file` is a path in the project and `line` is a number that exists in it. The report
  step checks this, and shows a finding without a real location as "Needs manual test", not Confirmed.
- **Medium and low**: verify one instance per rule, then give the rule a
  verdict (`rules` below) instead of checking hundreds of identical hits.
- **Duplicates** (the same secret from gitleaks and web-secure-verification,
  or the same sink from semgrep and the AI review): keep one, mark the other
  `false-positive` with the note `duplicate of Fxxx`.
- **Recalibrate** scanner severity to real exposure: `eval` on a constant is
  not critical; an IDOR on invoices is. Test fixtures, mocks and example keys
  are false positives (the scan already drops secret findings in test folders).
- **Package versions**: a *deprecated* package (the maintainer stopped fixing it) is
  `high`. A package that is merely behind a newer minor or patch version, with no
  known CVE, is `low` at most - never `high`. A version range (`>=`, `<=`, `^`, `~`)
  is a deliberate choice, not a finding; only a package with no version at all is.
- **Say it plainly**: every finding and every new check gets a plain-English line a
  non-security developer understands (what could happen, in one sentence). A new
  scanner also gets a line in `TOOL_DESC` in the runner.
- **Never write a secret value** - in chat, in `review.json` notes, titles or
  fixes, or in the summary - even weak or placeholder ones like `secret123` or
  `dev`. Write "the hardcoded JWT secret in server.js:7", never the value.
  (The report step also masks secret values in code samples and details as a safety net.)
- **Mobile apps**: check the OWASP Mobile Top 10 (2024) and MASVS-RESILIENCE. The `mobile-resilience`
  scanner only reports when there is no root / jailbreak check at all; judge whether the check that
  exists is real (see the checklists) and how sensitive the app is (payments, health, identity) before
  calling its absence more than `low`.
- Do not manufacture findings. "Nothing found in this area" is a valid result.

**Language of everything you write into the report:**

- Short sentences and common words. One idea in each sentence.
- Explain a technical term the first time, for example: "IDOR (opening another user's record by changing its ID)".
- Say what can happen to users, data or money before saying how.
- No filler, no marketing words, and no claim you did not check.
- Keep descriptions short: `detail`, `why` and each top risk `text` are at most two short sentences.

## 4. Write `<out>/review.json`

```json
{
  "profile": { "product": { "value": "...", "status": "known", "evidence": "README.md" }, "countries": [], "signals": {} },
  "compliance": { "checks": [ { "id": "P1", "status": "fail", "evidence": "signup.tsx:40 ...", "fix": "...", "findings": ["A001"] } ] },
  "summary": {
    "executive": "2-3 short sentences for a non-technical client: overall posture, the most serious risks in business terms, what to do first. Blank line between paragraphs.",
    "scope": "What was reviewed: mode, stacks, projects.",
    "limitations": "Tools that did not run and why, areas not reviewed, anything assumed."
  },
  "verdicts": { "F003": { "status": "confirmed", "severity": "high", "note": "Reachable from POST /api/upload without auth", "title": "optional: plain-English title", "fix": "optional: concrete fix" } },
  "rules": { "semgrep:<check_id>": { "status": "false-positive", "note": "Only used on constant strings" } },
  "routes": [
    { "method": "GET", "path": "/api/orders/:id", "file": "src/app/api/orders/[id]/route.ts", "line": 5, "auth": "session", "note": "no ownership check (see idor)" },
    { "method": "POST", "path": "/api/contact", "file": "src/app/api/contact/route.ts", "line": 3, "auth": "none" }
  ],
  "reviewed": ["src/app/api/orders/[id]/route.ts"],
  "added": [
    { "rule": "idor", "severity": "critical", "title": "Any user can read any order",
      "file": "src/app/api/orders/[id]/route.ts", "line": 12, "owasp": "A01", "cwe": "CWE-639",
      "detail": "GET loads the order by id without checking it belongs to the session user.",
      "trace": "params.id (route.ts:8) -> db.order.findUnique({id}) (route.ts:12) -> JSON response; no userId filter",
      "exploit": "GET /api/orders/1002 with user A's session cookie returns user B's order",
      "fix": "Filter the query by session.userId and return 404 otherwise." }
  ]
}
```

`added` findings are numbered `A001`, `A002`, ... in the order you list them; use those ids in `findings`, `ids` and
`ref`. A verdict's `note` is printed to the client under "Why it matters", so write it for them.

**Report detail fields (all optional, fill them for critical, high and medium findings).** On each `added`
finding and each verdict: `who` (who can use it: Public, Any signed-in user, Admin ...), `effort` (`S` under 2h,
`M` up to 2 days, `L` more), `risk_type` (list: Cyber, Business, Compliance, Legal), `why` (why it matters, one or
two sentences), `verify` (how to check the fix), `before` and `after` (short code of the fix), `others` (other
places with the same flaw), `topic` (category label such as "Access control"). Use `"category": "quality"` for
code-quality findings (no tests, huge functions, dead code). Report-level fields, only when you saw concrete
evidence: `top_risks` `[{"title","text","ids":["A001"]}]`, `context` `[{"name":"Customer orders","why":"home
addresses","ids":["A001"]}]` (which sensitive data the findings put at risk), `legal` `[{"name","text"}]`,
`strengths` `[{"title","text"}]` (controls that are done well), `chains` `[{"title","steps":[{"ref":"A001",
"label":"IDOR"}],"goal":"Customer data"}]` (findings that combine into one attack), `manual_checks` (things the
team must check outside the code), `roadmap`, and `summary.quality` (a short paragraph).

**Pentest-style evidence (static, nothing is run).** For every critical and high finding, and every
injection, SSRF or access-control finding, set `trace` (entry point -> each hop -> sink, with
`file:line`) and `exploit` (the one request a tester would send; no real secrets, no destructive
payload). A finding with no traceable path stays a `suspicion`. List **every** route you found in
`routes` with its auth level (`none`, `session`, `role:<name>`, `api-key`); the report marks write
routes with `auth: none`. Check the auth and session items in `general.md` against the code and name
the file:line (or report the control as missing). This is code review: the report states that no
runtime testing was done.

The report is branded (logo from `assets/logo.png`, embedded) and has, in order: executive summary, risk context,
compliance (a score per rule), scope and method, project snapshot, detailed findings, how the findings connect,
compliance and code quality, what is done well, appendices. A section with nothing to show is left out. Give every verdict
a short plain-English `title` and a concrete `fix` so the appendix reads well.

A verdict may set `title`, `fix`, `trace` and `exploit` when the scanner's raw wording is unclear or has no fix.
`status` is `confirmed`, `suspicion` or `false-positive`; findings with no
verdict show as `unverified`. Rule keys are `<source>:<rule>` exactly as in
`scan.json`. `added` holds the AI review's verified findings; `owasp` is the
2021 id (`A01`-`A10`); the report converts it to Top 10:2025. Set `owasp2025`, `api` and `llm` as `general.md`
says when they apply. For a mobile project (`flutter`, `react-native`, `android`, `ios`) also set
`"mobile"` to the OWASP Mobile Top 10 (2024) id (`M1`-`M10`); the report then shows a separate
Mobile Top 10 table. Privacy, licensing and other client-facing compliance
observations (see `general.md`) go in `added` with `"category": "compliance"`;
the report lists them separately from code defects.

Write the executive summary for the client, not the developer: what could
happen to their users, data or money, how likely it is, and what to do first.
No tool names, no CWE numbers, no file paths.

## 5. Report

```bash
python3 "$SR" report --dir <out>
```

Writes `<out>/report.html` - one self-contained file (no external assets,
light and dark, prints cleanly to PDF) that can be emailed to a client - and
prints the developer list.

## 6. Reply

- Overall risk and counts by severity.
- The compliance result, the rules marked "Please confirm", and every `WARNING` line the report step printed.
- The developer list: `[SEVERITY] file:line - issue - fix` for confirmed
  findings, then suspicions labelled as such. Compliance and quality findings are tagged. In `diff` mode note that
  pre-existing findings outside the diff are excluded and not blocking.
- Tools that were skipped or failed, with the reason.
- The report path.

Do not fix code, commit, or push unless asked. Never run
`web-secure-verify scan --fix` - it edits files interactively.

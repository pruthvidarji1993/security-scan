# security-scan

![security-scan: security, business-logic and compliance checks for any project, in one report](docs/social-preview.png)

## 🚀 Run it

> [!TIP]
> **Open a terminal in your project folder, copy one command, press Enter.**

```bash
# Scan the project you are in (asks a few questions first)
bash <(curl -fsSL -H "Accept: application/vnd.github.raw" https://api.github.com/repos/pruthvidarji1993/security-scan/contents/run.sh)
```

```bash
# Scan another folder
bash <(curl -fsSL -H "Accept: application/vnd.github.raw" https://api.github.com/repos/pruthvidarji1993/security-scan/contents/run.sh) /path/to/project
```

```bash
# Free scanners only, no AI review and no tokens
bash <(curl -fsSL -H "Accept: application/vnd.github.raw" https://api.github.com/repos/pruthvidarji1993/security-scan/contents/run.sh) --no-ai
```

You need `python3` 3.10+ and `git`; the AI review also needs the `claude` CLI. Details: [Quick start](#quick-start).

## What is this?

**security-scan** is a one-command checkup for any software project. Point it at a project folder and it tells
you, in plain language, where the security risks are, which business rules can be abused, and which privacy and
compliance gaps the code shows, with how to fix each one. No security background needed.

It works out what your project is built with (Next.js, React, Node and NestJS APIs, Vue/Nuxt, Angular, Django,
Flask, FastAPI, PHP/Laravel, React Native, Flutter, native Android, Java/Kotlin services, native iOS, Docker),
runs the right security tools for it, and can then have Claude read your code for what tools usually miss.

| You get | What it answers |
|---|---|
| **Security** | Can someone read or change other users' data, skip login, inject commands, or use a leaked key? |
| **Business logic and money** | Can a price be changed by the client, a coupon reused, a payment doubled, a refund oversized? |
| **Compliance** | Which privacy and industry rules may apply to this product, and what is missing in the code? |
| **Dependencies and versions** | Which libraries have known flaws, and which frameworks no longer get security fixes? |
| **Code health** | Missing timeouts, unsafe retries, missing transactions, missing tests, very large files |
| **A plan** | A score, what to fix first, effort for each fix, and what changed since the last scan |

## Why use it

- **Zero setup.** It detects your stack and picks the right checks itself.
- **Understands the product first.** It works out the industry, countries, user roles, main flows and sensitive
  data, marks each as Known or Assumed, and uses that to judge risk and choose compliance rules.
- **Finds what basic tools miss.** Scanners cannot tell whether one user can read another user's data. The optional
  Claude review looks for exactly that, and a second pass tries to disprove every Critical and High finding.
- **One report, ready for a client.** Plain language, the affected file and line, how it could be exploited, and how
  to fix it. Secrets are masked, and the report is checked before it is saved.
- **Honest about limits.** What was not checked says so. It never claims a product is secure. Compliance results come from reading the code and are not a certification.
- **Safe to run.** `scan.py` / `run.sh` only read your project and save reports outside it.
- **Pay only for what you choose.** Scanners are free. The Claude review is optional, and its cost is shown.
- **One developer or a whole team.** Run it by hand, on several repositories together, on a schedule, in CI with a
  pass/fail result, or as `/secure-review` inside Claude Code.

## How it works

![How a scan runs: run one command, check tools, detect your stack, run scanners and an optional AI review, get one HTML report](docs/how-it-works.gif)

A missing tool is offered for install before anything else runs. Scanners (SAST, dependencies,
secrets) run by default and are free. The Claude code review is the one optional, paid step — on by
default when you answer the questions, skippable with `--no-ai`. Both feed one merged, verified
HTML report. Every run after the first only looks at what changed since the last scan (unless you
ask for a full rescan with `--full`), so repeat scans are fast and, for the AI review, cheap.

## Which code gets scanned

- **The branch you have checked out.** `--branch latest` scans the branch with the newest commit (by commit date
  and time), local or remote-tracking; `--branch <name>` scans that branch. A branch that is not checked out is
  read from a temporary copy: your checkout and uncommitted work stay as they are (and are not part of that scan),
  and there is no `node_modules` in it, so some JavaScript checks are skipped. Nothing is fetched, so run
  `git fetch` first to include what others pushed.
- **No git history** (a zip download, or a repo with no commits): the folder is scanned as it is.

## Business context and compliance

Every AI review first works out what the product is: industry, countries, users, roles, main flows, sensitive data,
and whether it takes payments, handles health or children's data, uses AI or has a public website. Each fact is marked
**Known** (stated in the repo or by you) or **Assumed** (inferred from the code). The bug-finding rounds get this as
background.

In a terminal it asks up to four short questions when the repo does not say, once per project. For CI, add an optional
`.security-scan.json` to the project:

```json
{"industry": "pharmacy", "countries": ["India", "Jordan"], "users": "patients and pharmacists",
 "payments": true, "health": true, "children": false, "ai": false, "public_web": true, "live": true}
```

The project file is treated as untrusted: it can add a rule, but `false` cannot switch off what the code shows.

The **Compliance** review area chooses rules from those facts: GDPR, India DPDP and CERT-In, Jordan, UAE and Saudi
data protection, California, PCI DSS, HIPAA, COPPA, the EU AI Act and accessibility. Each rule shows **Applies**,
**Likely** or **Please confirm**, the reason, what was seen in the code, the gap and linked findings, and what its
dates rest on. Jordan, UAE and Saudi rules are basic checks only: their dates and deadlines were not verified.
It is not legal advice or a certification. [What each date and limit rests on](docs/law-check.md).

## What gets scanned

It picks the right checks for your project by itself. You do not choose a platform.

| Your project | Security standard used in the report | What it looks at |
|---|---|---|
| Web app or API (Next.js, React, Node, Django, Flask, FastAPI, PHP/Laravel, Java/Kotlin services) | **OWASP Top 10 (2025)**, plus **API Security Top 10 (2023)** for server projects and **LLM Top 10 (2026)** for projects with AI features | Injection, broken login and access control, weak crypto, misconfiguration, vulnerable libraries |
| Mobile app (Flutter, React Native, Android, iOS) | **OWASP Top 10 + OWASP Mobile Top 10 (2024)**: a second table, M1 to M10 | Insecure storage, cleartext HTTP, debuggable builds, hardcoded keys, weak crypto, risky libraries, and **rooted-device / jailbreak detection** (M7) |
| Any project | Secrets and dependencies | Passwords and keys in code and git history, libraries with known vulnerabilities, risky dependency setups |
| Any project (optional, uses Claude tokens) | Claude code review | What tools miss: users seeing other users' data, missing login checks, forged tokens |

The mobile table lists **M1 Improper Credential Usage, M2 Supply Chain, M3 Insecure Authentication / Authorization, M4 Input / Output Validation, M5 Insecure Communication, M6 Privacy Controls, M7 Binary Protections (root / jailbreak, obfuscation), M8 Misconfiguration, M9 Insecure Data Storage, M10 Insufficient Cryptography**. A web-only project does not get it.

## Quick start

**1. You need:** `python3` 3.10+, `git`, and the `claude` CLI logged in. Without `claude` it
still runs, but only the automatic tools, not the code review.

If any of these are missing, the command below detects it, tells you what's missing, and asks
before installing anything (`brew` on macOS; `apt`/`dnf`/`yum`/`pacman`/`zypper`/`apk` with `sudo`
on Linux; `npm` for the `claude` CLI). Say no and it explains how to install it yourself instead.
Installing `claude` still leaves you needing to log in once (just run `claude`) before the AI
review can run.

**2. Install your project's dependencies** (`npm install`, `composer install`, `pod install`, `flutter pub get`).
The scan never installs them for you, because install scripts can run any code.

### ▶️ 3. Run this command from inside your project

> [!IMPORTANT]
> **Open a terminal in your project folder, paste this one line, press Enter:**
>
> ```bash
> bash <(curl -fsSL -H "Accept: application/vnd.github.raw" https://api.github.com/repos/pruthvidarji1993/security-scan/contents/run.sh)
> ```
>
> That is all. It detects your platform (web or mobile) and scans for the matching OWASP risks.

To scan another folder, add its path at the end. Your project is never changed: nothing is
added, edited or committed.

**4. Answer the short questions** (see [Choosing what to scan](#choosing-what-to-scan)): how to run
(with or without Claude), which scanners, which areas Claude should review, and which model.
**Pressing Enter on every question now runs the scanners and the full Claude review, which uses tokens.** The
first question shows a cost estimate from the rounds it will really make; when that can pass $5 you must type `yes`,
anything else runs the free scanners only.

## Choosing what to scan

In a terminal, the scan asks a few questions. Type numbers separated by commas. Every list ends
with **All** and **Skip (none)**; `n` also means none.

1. **How should the scan run?** (Enter = 2)
   1) Scanners only (free, no Claude), 2) Scanners + AI review (uses tokens), 3) AI review only (uses tokens).
2. **Scanners** (free, no AI; asked for 1 and 2): SAST (semgrep, bandit, Flutter and Android/iOS config checks,
   container and infrastructure config checks), SCA (pip-audit, npm audit, osv-scanner, supply-chain checks),
   Secret scanning (gitleaks). Enter = all three.
3. **AI review depth** (asked for 2 and 3, before the areas question): 1) **Quick** - fast check: authorization,
   data security, key management and compliance only, sonnet, diff-only (skips the periodic full re-scan); 2) **In-Depth** -
   all seven areas, today's default; 3) **Custom** - choose areas and model yourself. Enter = In-Depth.
4. **AI code review by area** (uses tokens; only asked if you picked Custom above): Authentication, Authorization,
   Data security, Endpoint, Confidentiality, Key management, Compliance. Enter = all seven.
5. **Model** (only if an area is selected; skipped for Quick, which always uses sonnet): machine default, sonnet or opus.

If you pass `--no-ai`, `--types`, `--focus`, `--model` or `--speed`, the question(s) they answer are not
asked, and question 1 (run mode) is skipped too once `--no-ai`, `--types` or `--focus` is given.

After these questions, up to four short questions about the business (countries, industry, payments, live) are asked
once per project, before anything is scanned, so you can walk away afterwards. They are not asked when any of those
options is given, when there is no terminal, or when `.security-scan.json` already answers them.

Login, permission and data-leak problems are found only by the Claude review, not by the scanners.
Fewer areas means a shorter, cheaper review, but problems outside those areas are not looked for.

Scheduled and piped runs (cron, CI) never ask: with no options they run all scanners, all seven areas and
your `claude` CLI's default model, which is the paid path. See [CI (Jenkins, GitHub Actions)](#ci-jenkins-github-actions).

## Options

Add these after the command (or after the path). Any option skips the question it answers.

| Option | What it does |
|---|---|
| `--full` | Check the whole project, not just what changed |
| `--types sast,sca,secrets` | Scanners to run (or `none`). Add `ai` to also review every area |
| `--focus authn,authz,data,endpoint,confidentiality,keys,compliance` | AI review areas (or `none`) |
| `--speed quick\|deep\|custom` | AI review depth: Quick (authz/data/keys/compliance, sonnet, diff-only), In-Depth (all areas), Custom (ask) |
| `--model sonnet` | Model for the Claude review (any name `claude` accepts) |
| `--branch latest\|current\|<name>` | Branch to scan (default `current`: your checkout) |
| `--no-ai` | No Claude review (free, but less thorough) |
| `--no-open` | Do not open the report in the browser |
| `--combine` | With two or more paths: one summary page over them, plus checks between them |
| `--fail-on critical\|high` | Exit with an error when open findings at that level remain (see CI) |
| `--strict` | With `--fail-on`: findings that need a manual test also fail the build |

Example: `--types sast,secrets --focus authz,keys --model sonnet` asks nothing and runs two
scanners plus a Claude review of authorization and key management.

## CI (Jenkins, GitHub Actions)

No terminal means no questions, so pass options. Free scan, no Claude and no API key:

```bash
./run.sh . --no-open --no-ai --types sast,sca,secrets --full
```

With the Claude review, the `claude` CLI must be installed and logged in on the agent. `--model` only
picks a model name; it does not carry credentials. In Jenkins, store `ANTHROPIC_API_KEY` as a secret
text credential:

```groovy
withCredentials([string(credentialsId: 'anthropic-api-key', variable: 'ANTHROPIC_API_KEY')]) {
  sh './run.sh . --no-open --types sast,sca,secrets --focus authn,authz,keys --full'
}
```

Without `--fail-on` the step passes even when findings exist. To fail the build, add it:

```bash
./run.sh . --no-open --no-ai --types sast,sca,secrets --fail-on high
```

| Exit code | Meaning |
|---|---|
| `0` | No open finding at that level in what was checked |
| `1` | Open Critical findings (`--fail-on critical`), or Critical or High ones (`--fail-on high`) |
| `2` | The scan could not check everything: a scan, scanner or AI review failed, files were left unread, or an option was wrong |

- Open findings include ones carried from earlier scans, security and compliance, not code quality.
- Scanner results that nobody checked (`--no-ai`) count. Findings marked "Needs manual test" are printed but do not fail the build; add `--strict` to make them fail it.
- A scan starts in full again after one where a scanner failed or uncommitted changes were read, and on another branch.
- A pass covers only the scanners and AI areas you selected. A skipped scanner (for example no lockfile) does not
  fail the build; the report lists it.

## Reading the report

The report starts with a cover (audit ID, created and updated dates, version), then:

1. **Executive summary:** score, overall risk, GDPR (or main rule) percentage, what to do first, top risks
2. **Risk context:** which sensitive data the findings put at risk (when the review identified it)
3. **Compliance:** a score per rule (Compliant, Partial compliance or Not compliant), each requirement, and why the rule applies
4. **Scope and method:** what was and was not checked
5. **Project snapshot:** product, users, flows, countries, framework support, API routes and their login checks
6. **Detailed findings** and **appendices** (OWASP checklists, all findings grouped by type, a glossary)

- **Overall risk** is the worst confirmed security problem: Critical, High, Moderate, Low, or
  No confirmed issues. A confirmed Critical or High compliance problem raises it too.
- **Compliance** is rated separately: the worst confirmed compliance finding, or the number of compliance gaps.
- **Security score** (0 to 100) covers security findings only: Critical 20, High 8, Medium 3, Low 1 points, repeats
  add less, unconfirmed count half. With a confirmed High it is at most 74, with a confirmed Critical at most 49.
- Each finding says where it is (`file:line`), how someone could exploit it, and how to fix it.
- **Confirmed**: Claude checked it and it is real. **Suspicion**: looks wrong but could not be
  proven. **Unverified**: found by a tool, not checked by Claude (for example with `--no-ai`, or when it
  is outside the AI areas you picked).
- A finding from Claude must point to a file and line that exist, otherwise it is shown as "Needs manual test".
  A second Claude pass then tries to disprove every confirmed Critical and High finding.
- **New, Still open, Fixed** (from the second scan on): a finding is Fixed only when the check that found it ran again
  on that file, or the file is gone. If this scan did not check it again, it stays open and the report says so.
- **Checklist status:** `PASS` means the area was checked and nothing was found. `PARTLY CHECKED` and `NOT CHECKED`
  mean that a scanner was skipped, an AI area was not selected, or some files were not read.
- **OWASP Mobile Top 10** (mobile apps only): a second coverage table, M1-M10. A row with `-` was
  checked and nothing was found; it is not proof the area is secure. Other rows say `partly checked` or `not checked`. Root / jailbreak detection is
  M7. Client-side detection can be bypassed, so a missing check is rated Low, a hint to harden
  apps that handle money, health or identity data.
- **Checks table:** each tool has a one-line description of what it does. Look for `skipped` rows. Each one says what was not checked and why
  (usually a missing dependency or lockfile).
- **Scope** says how much code Claude read, e.g. "read 120 of 150 source files". Files it did
  not reach are listed and are read first on the next scan. Source files of 200 KB or more are never sent to
  Claude; the report names them so you can check them by hand.

The report is a single HTML file (light and dark mode, an "Export as PDF" button, safe to email).
[Download a sample](docs/sample-report.html).

![Sample security report](docs/sample-report.png)

Where reports are saved: `~/.cache/security-scan/reports/<date>/<project>/report.html`, next to
`findings.txt` (a plain list for developers).

## Several repositories in one product

```bash
./run.sh ../web ../api ../mobile --combine
```

Each repository gets its own report. `combined.html` shows each one's ratings and links to them, and with the AI
review it also checks between them: routes one side calls, roles and permissions, status values, and login settings.
A confirmed Critical or High **security** problem between repositories fails `--fail-on`. Mismatches that only break a
feature are listed but never fail the build. These checks read the folders as they
are checked out.

## Time and cost

The scanners are free. Only the Claude review costs tokens, and it is kept small:

- A file that has not changed since it was last reviewed is not sent again, on any branch; its earlier findings
  are reused. If a shared auth or middleware file changes, everything is read again. A file is also read again when
  you pick another model or effort, and the periodic full scan (`full_scan_every_days`) reads everything.
- A round holds at most 40 files and 250 KB of code. Migrations, seeds, scripts, CI files, Dockerfiles and the Prisma
  schema are read too, after the application code, so a large project may cost more than before.
- Rounds run at `medium` effort, whatever your own Claude setting is.
- The compliance assessment is reused only while the source code is identical (and for at most 30 days); the report
  shows the date it was made.
- `--full` ignores all of this and reads everything again.

- Claude reads your code in rounds of 40 files, run continuously in parallel (how many at once
  scales with project size - see `review_parallel` below) rather than waiting for a fixed batch to
  fully finish before starting the next one. Every file in a round is read in full up front, not
  fetched one at a time, so a round's time goes mostly to analysis, not file access. A round takes
  roughly 2-10 minutes and costs about $0.30-0.50.
- When there are Critical or High findings, a second check reads them again: one extra round for every 10 findings.
  Set `review_second_check` to `false` to turn it off.
- The cost of a first scan is the number of rounds times that. The estimate shown before the scan counts the rounds
  from the real file sizes (a round also stops at 250 KB), plus about three more for the business profile, compliance
  and second check. A backend with 1,400 files comes to about 40 rounds, roughly $12-20. Repeat scans usually take
  one round.
- If only non-code files changed (README, lockfile), Claude is not used.
- The total AI tokens, cost and wall-clock time are printed after every round and at the end of the
  run. Use `--no-ai`, or answer `n` to question 2, to spend nothing.

## What it checks

| Part | What it looks for |
|---|---|
| Scanners | Dangerous code patterns, passwords and keys committed to git (including old commits), libraries with known vulnerabilities, risky dependency setups (no version, installed from a URL, no lockfile) |
| Flutter apps | Tokens in SharedPreferences, disabled TLS checks, hardcoded keys, weak crypto, unsafe SQL and WebViews, secrets in logs, debuggable or backup-enabled Android builds, iOS App Transport Security off, release builds signed with the debug key |
| Android and iOS projects | Debuggable or backup-enabled builds, cleartext HTTP (manifest and network security config), iOS App Transport Security off, release builds signed with the debug key; Java/Kotlin/Swift code rules via semgrep |
| Java / Kotlin services | Injection, weak crypto, unsafe deserialization and XXE (semgrep with findsecbugs), vulnerable Maven libraries from `pom.xml`. Gradle projects need a `gradle.lockfile` (`./gradlew dependencies --write-locks`) |
| Containers and infrastructure config (Docker, docker-compose, Terraform) | Containers that run as root or in privileged mode, dangerous Linux capabilities, unpinned (`:latest`) images, cloud security groups open to the internet, public storage, databases open to the public internet, unencrypted storage, hardcoded cloud credentials |
| Mobile apps (OWASP Mobile Top 10) | For Flutter, React Native, Android and iOS projects the report adds an **OWASP Mobile Top 10 (2024)** table (M1-M10) next to the web Top 10, and tags each finding with its mobile category. Includes **rooted-device / jailbreak detection** (M7): the scan reports apps that have no root, jailbreak or tamper check, and Claude judges whether an existing check is real. Also covered: insecure storage, cleartext or user-CA network trust, debuggable builds, weak crypto, vulnerable libraries. Web-only projects do not get this table |
| Framework support | Next.js, Node.js, Angular, Vue, Nuxt, NestJS, Django, Laravel and PHP versions past or near end of support. Only versions written as one release line (`14.x`, `^14.2`, `==4.2`) are judged |
| Code health | Very large files and no tests. Reported as quality findings, not part of the security score. Project linters are not run, because they execute project code |
| Business logic (AI) | Prices trusted from the client, negative quantities, coupon reuse, double payment, oversized refunds, wrong status changes |
| Claude code review | Users reaching other users' data, admin pages without login checks, unverified tokens, injection, weak password storage, missing rate limits, unsafe uploads, risky deploy settings |

On a fresh clone, vulnerable npm libraries are still found from the lockfile, but some JavaScript
checks need `node_modules`, so install dependencies first for the full picture.

## Troubleshooting

| Problem | Fix |
|---|---|
| The `curl` command prints an error | Use git instead (also better on a shared office network, where GitHub limits requests): see below |
| "nothing was scanned: unchanged" | Nothing changed since the last scan. Add `--full` to scan again |
| No questions appear | You passed the matching option, or there is no terminal (cron, CI). Run it from a normal terminal |
| `--model haiku` fails | Use sonnet or opus |
| "a scan is already running" | Wait for the other scan to finish, or stop it with `pkill -f security-scan/scan.py` |
| `skipped` rows in the report | Install dependencies or commit the lockfile it names, then scan again |
| "AI review skipped: `claude` ..." / "AI review was selected but `claude` ..." | Checked once per run, before scanning starts, so a missing or logged-out `claude` CLI doesn't fail silently per repo. Install/log in to `claude`, or choose scanners only |

Git version of the quick start:

```bash
git clone https://github.com/pruthvidarji1993/security-scan.git ~/.cache/security-scan 2>/dev/null \
  || git -C ~/.cache/security-scan pull -q --ff-only
~/.cache/security-scan/run.sh /path/to/project
```

## Scan many projects on a schedule

```bash
./setup.sh --schedule      # every Monday at 09:00: launchd on macOS, cron on Linux
```

On Linux this adds a line to your crontab (re-running `--schedule` replaces it, so it's safe to
re-run); on macOS it installs a `launchd` agent. Logs go to `logs/scan.log` either way.

Then edit [`config.json`](config.json):

| Setting | Meaning |
|---|---|
| `projects` | Projects to always scan: a full path, or a folder name inside a root |
| `roots` | Folders to search for projects (up to 3 levels deep). `[]` = only `projects` |
| `exclude` | Project names or paths to skip (wildcards allowed) |
| `max_repos_per_run` | Most projects per run; the rest wait for the next run |
| `ai_review` | `false` = no Claude review, automatic tools only |
| `review_batch_files` | Files Claude reads per round (default 40) |
| `review_max_passes` | Most rounds per project per run. Default `0` = no limit, every source file is read. Set a number to cap cost; files left over are read first on the next scan |
| `review_parallel` | Rounds run at the same time. Default `"auto"`: scales with how many files are being reviewed (2 under 200 files, 3 under 1,000, 6 under 5,000, else 8), capped by `review_parallel_max`. Set a number to pin it (`1` if you hit Claude usage limits) |
| `review_parallel_max` | Upper bound for `"auto"` (default 8). Raising it finishes a large repo sooner but spends the same total tokens faster, and risks per-minute rate limits |
| `review_retry_backoff_sec` | Pause before retrying a round that wrote nothing back, e.g. during a usage-limit throttle (default 20). `0` = retry immediately |
| `review_second_check` | A second Claude pass tries to disprove each Critical and High finding (default `true`) |
| `review_batch_kb` | Most code per round (default 250) |
| `review_effort` | Claude effort per round: `low`, `medium` (default), `high`; `""` = your own setting |
| `compliance_every_days` | Longest a compliance assessment of unchanged code is reused (default 30). `0` = every run |
| `compliance_on_diff` | `true` (default): a changed source file means a new compliance assessment. `false`: small incremental scans keep the last assessment (the report says the code changed) until a full scan or `compliance_every_days` |
| `profile_every_days` | Longest the business profile is reused (default 30) |
| `branch` | `current` (default, your checkout), `latest` (the branch with the newest commit), or a branch name |
| `full_scan_every_days` | Do a full scan when the last one is this old (default 30). `0` = never |

New projects under `roots` are found automatically, and only projects with new commits are
scanned. `python3 scan.py` runs once now. Scheduled runs use all scanners and all seven AI areas
(they never ask questions).

## Use it inside Claude Code

`./setup.sh` adds the skill to Claude Code, so you can type `/secure-review` in any project.
Options: `diff` (only your changes, the default), `full` (whole project), `deps` (libraries only).
The skill does not ask the questions above and uses the model of your Claude Code session. The
questions belong to `scan.py` / `run.sh`.

## Safety

- It only reads your project. It never edits, commits or pulls, and reports are saved outside it.
  (`/secure-review` inside Claude Code is different: it saves reports in `.secure-review/` in the project and lists
  that folder in `.git/info/exclude`.)
- The Claude code review runs with no file-write tool at all - it cannot modify, create or delete
  anything, anywhere, not even its own report files (those are written by the scan tool itself,
  from Claude's answer). It also ignores any instructions found inside your code.
- Passwords and keys it finds are masked in the report, also in the code lines around another finding. Keys and passwords inside test
  folders (`tests/`, `__tests__/`, `fixtures/`, `*.test.js` and similar) are ignored.
- `run.sh` always uses the latest version on `main`. Pin a release tag if you need it to stay
  the same.

## For maintainers

```bash
python3 scan.py --selftest
python3 skill/secure-review/scripts/secure_review.py selftest
```

Built on the `secure-review` skill in [`skill/`](skill/secure-review/SKILL.md).

## License

[MIT](LICENSE)

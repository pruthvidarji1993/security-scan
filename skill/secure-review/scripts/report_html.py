"""Client report renderer: the "Security Audit & Code Review" layout (cover, executive summary with score,
risk context, scope, project snapshot, filterable findings, attack paths, code quality, strengths,
appendices). Called from secure_review.render(); `sr` is the secure_review module (constants + helpers).

Every field the AI review may add is optional. A scanner-only run still produces every section it has data
for; sections with nothing to say are left out and the rest are renumbered."""
import html
import re
from pathlib import Path

import business
import compliance
import standards

SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}
SEV_CLASS = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "informational"}
SEV_WEIGHT = {"critical": 20, "high": 8, "medium": 3, "low": 1, "info": 0}
EFFORT = {"S": "S (under 2 hours)", "M": "M (half a day to 2 days)", "L": "L (more than 2 days)"}
CATEGORY = {"A01": "Access control", "A02": "Cryptography", "A03": "Injection", "A04": "Design",
            "A05": "Configuration", "A06": "Dependencies", "A07": "Authentication", "A08": "Supply chain",
            "A09": "Logging", "A10": "Server-side requests"}
# Fix effort for findings whose fix is mechanical, used only when the review did not estimate one.
DEFAULT_EFFORT = {"osv-scanner": "S", "pip-audit": "S", "supply-chain": "S", "iac-checks": "S", "gitleaks": "S",
                  "native-config-checks": "S", "mobile-resilience": "M"}
AREA = {"security": "Security", "quality": "Code quality", "compliance": "Compliance"}
PREFIX = {"security": "SEC", "quality": "QLT", "compliance": "CMP"}
CONFIDENCE = {"confirmed": "Confirmed", "suspicion": "Needs manual test", "unverified": "Unverified (tool result, not checked)"}
PACKAGE_SOURCES = {"osv-scanner", "pip-audit", "supply-chain"}

GLOSSARY = [
    ("IDOR", "A user opens someone else's data by changing an ID in the URL or request."),
    ("SQL injection", "User input becomes part of a database command."),
    ("XSS", "Text from one user runs as code in another user's browser."),
    ("SSRF", "An attacker makes the server open an address of their choice."),
    ("JWT", "A signed login token."),
    ("OTP", "A one-time code, for example by email."),
    ("Webhook", "A message that another service sends to our API."),
    ("CSP", "A browser rule that lists which scripts may run."),
    ("CORS", "A browser rule that lists which websites may call the API."),
    ("CSRF", "A trick that makes a signed-in user's browser send a request they did not intend."),
    ("Idempotency key", "A unique value that stops the same request from running twice."),
    ("Transaction", "A group of database changes that all succeed or all fail."),
    ("401 and 403", "401: please log in. 403: you are logged in, but you may not do this."),
]

CSS = """
:root{--vivid:#1490FE;--midnight:#061D42;--bg:#FFFFFF;--bg-alt:#F5F5F5;--fg:#141414;--fg-muted:#5f5f5f;--border:#DADADA;--accent:#1490FE;--accent-fg:#FFFFFF;
--sidebar-bg:#141414;--sidebar-fg:#F5F5F5;--sidebar-muted:#9a9a9a;--sidebar-border:#292929;--card-gradient:linear-gradient(180deg,#061D42 0%,#1490FE 100%);
--sev-critical:#8f1d14;--sev-high:#c8402a;--sev-medium:#ec7a5c;--sev-low:#f6b4a2;--sev-informational:#9e9e9e;
--ink-critical:#FFFFFF;--ink-high:#FFFFFF;--ink-medium:#141414;--ink-low:#141414;--ink-informational:#141414;
--chart-track:#EEF2F6;--code-bg:#F5F7FA;--ok:#1a7f37;
--font-display:system-ui,-apple-system,'Segoe UI',sans-serif;--font-body:system-ui,-apple-system,'Segoe UI',sans-serif;
--font-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--r-sm:6px;--r-md:8px;--r-lg:12px;--r-xl:24px;--r-pill:999px;
--shadow-md:0 4px 12px rgba(0,0,0,.12);color-scheme:light}
@media(prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#121212;--bg-alt:#1b1b1b;--fg:#F5F5F5;--fg-muted:#a8a8a8;--border:#2e2e2e;--accent:#4aa8ff;--accent-fg:#0b0b0b;--sidebar-bg:#0b0b0b;--sidebar-border:#232323;
--sev-critical:#ffb4a4;--sev-high:#f07a62;--sev-medium:#c4503b;--sev-low:#8a3526;--sev-informational:#5c5c5c;--ink-critical:#141414;--ink-high:#141414;--ink-medium:#FFFFFF;--ink-low:#FFFFFF;--ink-informational:#FFFFFF;
--chart-track:#242a31;--code-bg:#1d2127;--ok:#56d364;color-scheme:dark}}
:root[data-theme="dark"]{--bg:#121212;--bg-alt:#1b1b1b;--fg:#F5F5F5;--fg-muted:#a8a8a8;--border:#2e2e2e;--accent:#4aa8ff;--accent-fg:#0b0b0b;--sidebar-bg:#0b0b0b;--sidebar-border:#232323;
--sev-critical:#ffb4a4;--sev-high:#f07a62;--sev-medium:#c4503b;--sev-low:#8a3526;--sev-informational:#5c5c5c;--ink-critical:#141414;--ink-high:#141414;--ink-medium:#FFFFFF;--ink-low:#FFFFFF;--ink-informational:#FFFFFF;
--chart-track:#242a31;--code-bg:#1d2127;--ok:#56d364;color-scheme:dark}
*,*::before,*::after{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--fg);font-family:var(--font-body);font-size:16px;line-height:1.6}
h1,h2,h3,h4{font-family:var(--font-display);line-height:1.25;margin:1.4em 0 .5em}h1{font-size:2.4rem;font-weight:700}h2{font-size:1.6rem;font-weight:600}h3{font-size:1.2rem;font-weight:600}h4{font-size:1rem;font-weight:600}
a{color:var(--accent)}code,pre{font-family:var(--font-mono);font-size:.88em}
pre{background:var(--code-bg);border:1px solid var(--border);border-radius:var(--r-md);padding:12px 14px;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.skip{position:absolute;left:-999px}.skip:focus{left:16px;top:16px;background:var(--bg);padding:8px;z-index:10}
.sidebar{position:fixed;inset:0 auto 0 0;width:264px;background:var(--sidebar-bg);color:var(--sidebar-fg);border-right:1px solid var(--sidebar-border);padding:24px 20px;overflow-y:auto;display:flex;flex-direction:column;gap:16px}
.sidebar .brand img{width:160px;height:auto;display:block}.sidebar .brand-text{font-family:var(--font-display);font-weight:700;font-size:1.2rem}
.doc-kind{margin:0;font-family:var(--font-display);font-size:.8rem;letter-spacing:.08em;text-transform:uppercase;color:var(--sidebar-muted)}
.toc{list-style:none;margin:0;padding:0}.toc a{display:block;color:var(--sidebar-muted);text-decoration:none;padding:6px 10px;border-radius:var(--r-sm);font-size:.92rem}
.toc a:hover{color:var(--sidebar-fg);background:#1f1f1f}.toc a[aria-current="true"]{color:#FFFFFF;background:#1d2b3d;box-shadow:inset 3px 0 0 #1490FE}
.sidebar-actions{margin-top:auto;display:flex;flex-direction:column;gap:8px}
.sidebar-actions button{font:inherit;font-size:.85rem;padding:8px 10px;border-radius:var(--r-md);border:1px solid var(--sidebar-border);background:transparent;color:var(--sidebar-fg);cursor:pointer}
.sidebar-actions button:hover{border-color:#1490FE}
main{margin-left:264px;padding:40px 56px 80px;max-width:1180px}
.doc-section{padding-top:8px;border-top:1px solid var(--border);margin-top:40px}.doc-section:first-of-type{border-top:0;margin-top:0}
.sec-num{display:inline-block;min-width:2.2em;margin-right:.6em;padding:2px 10px;border-radius:var(--r-pill);background:var(--accent);color:var(--accent-fg);font-size:.8em;text-align:center}
.cover{background:var(--card-gradient);color:#FFFFFF;border-radius:var(--r-xl);padding:48px;box-shadow:var(--shadow-md)}
.cover h1{margin:.2em 0}.cover .eyebrow{text-transform:uppercase;letter-spacing:.1em;font-size:.8rem;opacity:.85}
.cover dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px;margin:24px 0 0}.cover dt{opacity:.75}.cover dd{margin:0;font-weight:600;overflow-wrap:anywhere}
.confidential{margin-top:20px;font-size:.85rem;opacity:.85}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:20px 0}
.kpi{border:1px solid var(--border);border-radius:var(--r-lg);padding:14px 16px;background:var(--bg)}
.kpi .kpi-value{font-family:var(--font-display);font-size:2rem;font-weight:700;line-height:1.1}.kpi .kpi-label{color:var(--fg-muted);font-size:.85rem}.kpi .kpi-note,.kpi-note{color:var(--fg-muted);font-size:.78rem}
.hero{display:flex;flex-wrap:wrap;align-items:center;gap:24px;margin:16px 0}.hero .hero-figure{font-family:var(--font-display);font-size:4rem;font-weight:800;line-height:1}.hero .hero-caption{color:var(--fg-muted)}
.hero .meter{flex:1;min-width:240px}
.chart{display:block;max-width:100%;height:auto;font-family:var(--font-body)}
.chart .lbl,.chart .val{fill:var(--fg);font-size:12px}.chart .track{fill:var(--chart-track)}.chart .bar-accent{fill:var(--accent)}
.chart .sev-critical{fill:var(--sev-critical)}.chart .sev-high{fill:var(--sev-high)}.chart .sev-medium{fill:var(--sev-medium)}.chart .sev-low{fill:var(--sev-low)}.chart .sev-informational{fill:var(--sev-informational)}
.meter-fill{fill:var(--accent)}
.legend{display:flex;flex-wrap:wrap;gap:14px;list-style:none;padding:0;margin:8px 0 16px;font-size:.85rem}.legend li{display:flex;align-items:center;gap:6px}
.legend .swatch{width:12px;height:12px;border-radius:3px;display:inline-block}
.swatch.sev-critical{background:var(--sev-critical)}.swatch.sev-high{background:var(--sev-high)}.swatch.sev-medium{background:var(--sev-medium)}.swatch.sev-low{background:var(--sev-low)}.swatch.sev-informational{background:var(--sev-informational)}
.badge{display:inline-block;padding:1px 10px;border-radius:var(--r-pill);font-size:.78rem;font-weight:700;font-family:var(--font-display)}
.badge.sev-critical{background:var(--sev-critical);color:var(--ink-critical)}.badge.sev-high{background:var(--sev-high);color:var(--ink-high)}.badge.sev-medium{background:var(--sev-medium);color:var(--ink-medium)}
.badge.sev-low{background:var(--sev-low);color:var(--ink-low)}.badge.sev-informational{background:var(--sev-informational);color:var(--ink-informational)}
.badge.new{background:var(--ok);color:#fff}.badge.reopened{background:var(--sev-high);color:var(--ink-high)}
.data-table,main table{width:100%;border-collapse:collapse;margin:12px 0 20px;font-size:.92rem}
.data-table th,.data-table td,main table th,main table td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
.data-table th,main table th{font-family:var(--font-display);font-weight:600;background:var(--bg-alt)}.table-wrap{overflow-x:auto}.data-table code{word-break:break-word}
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:24px}figure{margin:0}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:12px 0;position:sticky;top:0;background:var(--bg);padding:8px 0;z-index:2}
.filters select,.filters input{font:inherit;font-size:.9rem;padding:6px 10px;border:1px solid var(--border);border-radius:var(--r-md);background:var(--bg);color:var(--fg)}
.filters input{min-width:220px;flex:1}.finding-count{color:var(--fg-muted);font-size:.85rem}
.finding{border:1px solid var(--border);border-radius:var(--r-lg);margin:8px 0;background:var(--bg)}
.finding>summary{list-style:none;cursor:pointer;padding:10px 14px;display:grid;grid-template-columns:auto auto 1fr auto;gap:10px;align-items:center}
.finding>summary::-webkit-details-marker{display:none}.finding .fid{font-family:var(--font-mono);font-size:.85rem;color:var(--fg-muted)}
.finding .ftitle{font-weight:600}.finding .floc{grid-column:3/4;font-family:var(--font-mono);font-size:.8rem;color:var(--fg-muted);word-break:break-all}
.finding .score{font-family:var(--font-display);font-weight:700;font-size:.8rem;white-space:nowrap}
.finding-body{padding:0 16px 14px;border-top:1px solid var(--border)}.finding-body dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:12px 0;font-size:.92rem}
.finding-body dt{color:var(--fg-muted)}.finding-body dd{margin:0;overflow-wrap:anywhere}.finding-body h4{margin:1.1em 0 .3em}.finding-body p{margin:.3em 0}
.evloc{font-family:var(--font-mono);font-size:.8rem;color:var(--fg-muted);margin:10px 0 4px;word-break:break-all}.evloc+pre{margin-top:0}
.ba{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px}.ba-l{margin:0 0 4px;font-family:var(--font-display);font-weight:600;font-size:.85rem}.ba pre{margin:0}
.callout{border:1px solid var(--sev-high);border-left:6px solid var(--sev-high);border-radius:var(--r-lg);padding:6px 20px 12px;margin:18px 0}
.warn{border:1px solid var(--sev-medium);border-left:6px solid var(--sev-medium);border-radius:var(--r-lg);padding:8px 16px;margin:14px 0}
.phase-card{border:1px solid var(--border);border-left:4px solid var(--accent);border-radius:var(--r-lg);padding:4px 18px 14px;margin:16px 0}
.checklist{list-style:none;padding-left:0}.checklist li::before{content:"\\2713";color:var(--accent);font-weight:700;margin-right:8px}
.chain{display:flex;flex-wrap:wrap;align-items:stretch;gap:8px;margin:10px 0}.chain .node{border:2px solid var(--accent);border-radius:var(--r-md);padding:8px 12px;min-width:150px;background:var(--bg)}
.chain .node b{display:block;font-size:.85rem}.chain .node span{font-size:.8rem;color:var(--fg-muted)}.chain .goal{border-color:var(--sev-high);background:var(--bg-alt)}
.chain .arrow{align-self:center;color:var(--fg-muted);font-weight:700}
.signatures{display:grid;grid-template-columns:1fr 1fr;gap:40px;margin-top:24px}.signature-line{border-top:1px solid var(--fg);margin-top:56px;padding-top:6px}
.st-ran,.st-confirmed,.st-PASS{color:var(--ok)}.st-failed,.st-FAIL{color:var(--sev-high)}.st-skipped,.st-PARTIAL,.st-PARTLY-CHECKED,.st-NOT-CHECKED{color:var(--sev-medium)}
.empty{color:var(--fg-muted);font-style:italic}.page-footer{margin-top:64px;padding-top:16px;border-top:1px solid var(--border);color:var(--fg-muted);font-size:.8rem}
.finding>summary:focus-visible,.sidebar button:focus-visible,a:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
@media(max-width:900px){.sidebar{position:static;width:auto;height:auto;padding:16px}.toc{display:none}.sidebar-actions{flex-direction:row}main{margin-left:0;padding:20px 16px 60px}
.cover{padding:28px 20px}.hero .hero-figure{font-size:3rem}.finding>summary{grid-template-columns:auto 1fr}.finding .floc{grid-column:1/-1}.signatures{grid-template-columns:1fr}
.ba{grid-template-columns:1fr}.finding .score{grid-column:1/-1}.kpi .kpi-value{font-size:1.6rem}.filters{position:static}.finding .ftitle{grid-column:1/-1}}
@page{size:A4;margin:12mm}
@media print{:root{color-scheme:light}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}.sidebar,.filters,.skip{display:none!important}main{margin:0;padding:0;max-width:none}
.doc-section{break-before:page;border-top:0}.doc-section:first-of-type{break-before:auto}.kpi,.phase-card,table,figure,svg{break-inside:avoid}.finding{break-inside:auto}
.finding[hidden]{display:block!important}.ba{grid-template-columns:1fr}a{color:inherit;text-decoration:none}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
"""

JS = """
(function(){"use strict";var root=document.documentElement;
function store(k,v){try{if(v===undefined){return window.localStorage.getItem(k);}window.localStorage.setItem(k,v);}catch(e){return null;}return null;}
var toggle=document.getElementById("theme-toggle");
function applyTheme(t){if(t){root.setAttribute("data-theme",t);}var d=t?t==="dark":window.matchMedia("(prefers-color-scheme: dark)").matches;
if(toggle){toggle.textContent=d?"Light mode":"Dark mode";toggle.setAttribute("aria-pressed",String(d));}}
applyTheme(store("security-report-theme"));
if(toggle){toggle.addEventListener("click",function(){var c=root.getAttribute("data-theme")||(window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");
var n=c==="dark"?"light":"dark";store("security-report-theme",n);applyTheme(n);});}
var pb=document.getElementById("print-btn");if(pb){pb.addEventListener("click",function(){window.print();});}
var opened=[];window.addEventListener("beforeprint",function(){opened=[];document.querySelectorAll("details.finding:not([open])").forEach(function(d){d.setAttribute("open","");opened.push(d);});});
window.addEventListener("afterprint",function(){opened.forEach(function(d){d.removeAttribute("open");});});
var links={};document.querySelectorAll(".toc a").forEach(function(a){links[a.getAttribute("href").slice(1)]=a;});
if("IntersectionObserver" in window){var ob=new IntersectionObserver(function(es){es.forEach(function(en){if(en.isIntersecting&&links[en.target.id]){
Object.keys(links).forEach(function(k){links[k].removeAttribute("aria-current");});links[en.target.id].setAttribute("aria-current","true");}});},{rootMargin:"-20% 0px -70% 0px"});
document.querySelectorAll("section.doc-section").forEach(function(s){ob.observe(s);});}
var cards=Array.prototype.slice.call(document.querySelectorAll("details.finding"));
var selects=Array.prototype.slice.call(document.querySelectorAll(".filters select[data-filter]"));
var search=document.getElementById("finding-search"),count=document.getElementById("finding-count");
function applyFilters(){var q=search?search.value.trim().toLowerCase():"",shown=0;
cards.forEach(function(c){var ok=selects.every(function(s){return !s.value||c.getAttribute("data-"+s.getAttribute("data-filter"))===s.value;});
if(ok&&q){ok=(c.getAttribute("data-text")||"").indexOf(q)!==-1;}c.hidden=!ok;if(ok){shown+=1;}});
if(count){count.textContent=shown+" of "+cards.length+" findings";}}
selects.forEach(function(s){s.addEventListener("change",applyFilters);});if(search){search.addEventListener("input",applyFilters);}if(cards.length){applyFilters();}
function cardOf(id){var t=document.getElementById(id);return t&&t.closest("details.finding");}
if(location.hash&&location.hash.indexOf("#f-")===0){var t=cardOf(location.hash.slice(1));if(t){t.setAttribute("open","");}}
document.addEventListener("click",function(ev){var a=ev.target.closest&&ev.target.closest('a[href^="#f-"]');if(!a){return;}
var t=cardOf(a.getAttribute("href").slice(1));if(t){t.hidden=false;t.setAttribute("open","");}});
})();
"""


def brief(text, limit=260):
    """The first whole sentences of a text that fit in `limit` characters, and always at least the first one."""
    out = ""
    for sentence in re.split(r"(?<=[.!?])\s+", " ".join(str(text or "").split())):
        if out and len(out) + len(sentence) >= limit:
            break
        out = f"{out} {sentence}".strip()
    return out


def attach_evidence(root, findings, context=2, max_lines=12, mask=lambda text, file: text):
    """Add the flagged source lines (with a little context) to each finding, so the report shows the code.
    Secret findings get none. `mask` hides secret values, because the lines around a finding can hold a password
    that no scanner flagged; cmd_report redacts literals on flagged lines afterwards as a second guard."""
    root = Path(root).resolve()
    cache = {}
    for f in findings:
        if f.get("evidence") or f.get("moved_away") or not (f.get("file") and f.get("line")) or f.get("source") == "gitleaks":
            continue
        try:
            p = (root / f["file"]).resolve()
            if root not in p.parents or p.stat().st_size > 2_000_000:
                continue
            lines = cache.get(p) or cache.setdefault(p, p.read_text(encoding="utf-8", errors="ignore").splitlines())
        except (OSError, ValueError):
            continue
        a, b = max(1, f["line"] - context), min(len(lines), f["line"] + context)
        if a > b:
            continue
        # masked before the lines are cut: a cut quote would hide the end of the value from the pattern
        code = "\n".join(l[:200] for l in mask("\n".join(l[:2000] for l in lines[a - 1:b][:max_lines]), f["file"]).split("\n"))
        f["evidence"] = [{"loc": f"{f['file']}:{a}-{b}" if b > a else f"{f['file']}:{a}", "code": code}]


def score_of(findings):
    return score_parts(findings)[1]


def score_parts(findings):
    """100 minus weighted findings. A group of identical hits counts once, plus a quarter per extra place
    (max four), so 200 copies of one lint rule cannot zero the score. Unconfirmed results count half."""
    groups = {}
    for f in findings:
        if f.get("category", "security") == "security" and f["status"] != "false-positive":
            groups.setdefault((f["source"], f.get("rule") or f["title"], f["severity"], f["status"]), []).append(f)
    penalty = 0.0
    for (_, _, sev, status), g in groups.items():
        penalty += SEV_WEIGHT.get(sev, 0) * (1 + 0.25 * min(len(g) - 1, 4)) * (1 if status == "confirmed" else 0.5)
    points = max(0, round(100 - penalty))
    sev = {f["severity"] for g in groups.values() for f in g if f["status"] == "confirmed"}
    cap = 49 if "critical" in sev else 74 if "high" in sev else 100  # keeps score and verdict consistent
    return points, min(points, cap)


def score_verdict(score, crit, high):
    if crit:
        return "Poor. Do not release until the Critical findings are fixed."
    if high:
        return "Needs work. Fix the High findings before release."
    if score >= 90:
        return "Good. Only small items remain."
    return "Fair. Plan the remaining fixes."


CHECK_STATUS = {"pass": ("PASS", "Met"), "partial": ("PARTIAL", "Partly met"), "fail": ("FAIL", "Not met"),
                "not-verified": ("NOT-CHECKED", "Cannot tell from code"), "not-applicable": ("", "Not applicable")}
# Area names a non-lawyer can read, for the compliance score table
AREA_NAME = {"gdpr": "GDPR (privacy law)", "dpdp": "DPDP (India privacy law)", "cert-in": "CERT-In (India incident rules)",
             "jordan": "Jordan PDPL (privacy law)", "uae": "UAE PDPL (privacy law)", "saudi": "Saudi PDPL (privacy law)",
             "ccpa": "CCPA (California privacy law)", "other-privacy": "Local data protection law", "pci": "PCI DSS (card payments)",
             "hipaa": "HIPAA (US health data)", "health": "Local health data rules", "coppa": "COPPA (US children's privacy)",
             "eu-ai": "EU AI Act (AI rules)", "accessibility": "Accessibility (WCAG 2.2)"}
# Appendix B: every finding in one of these groups: (anchor, title, what it means)
FINDING_TYPES = (("vuln", "Security vulnerabilities", "Weaknesses an attacker could use."),
                 ("secret", "Passwords, keys and login tokens", "Secrets that are exposed or stored where they can be stolen."),
                 ("build", "Server, build and package setup", "Settings of containers, releases and third-party libraries."),
                 ("comp", "Compliance and privacy", "Issues that affect users' personal data."),
                 ("code", "Code problems", "Bugs, missing tests and untidy code."))
SECRET_WORDS = re.compile(r"secret|token|api.?key|password|\botp\b|credential", re.I)
BUILD_RULES = re.compile(r"dockerfile|docker-compose|terraform|package_managers", re.I)
BUILD_SOURCES = PACKAGE_SOURCES | {"iac-checks", "native-config-checks", "version-support"}


def finding_type(f, topic):
    """Which appendix group a finding is listed in."""
    rule, cwe = f.get("rule") or "", re.sub(r"\D", "", str(f.get("cwe") or ""))
    if f.get("category") == "compliance" or topic == "Logging":
        return "comp"
    if f["source"] == "gitleaks" or cwe in ("256", "257", "259", "522", "798", "1004") or SECRET_WORDS.search(f"{f['title']} {topic} {rule}"):
        return "secret"
    if f["source"] in BUILD_SOURCES or BUILD_RULES.search(rule) or f.get("owasp") == "A06" or topic in ("Supply chain", "Dependencies"):
        return "build"
    return "code" if f.get("category") == "quality" else "vuln"


def profile_of(review):
    """The business profile in a safe shape; None when there is none."""
    return business.build(review["profile"]) if isinstance(review.get("profile"), dict) else None


def compliance_rows(review):
    """Every selected check with its answer; [] when the compliance review did not run."""
    data, profile = review.get("compliance"), profile_of(review)
    if not (compliance.answers(data) and profile):
        return []
    return compliance.results(profile, data)


def compliance_status(review):
    """(headline, gaps, assessed). Never "compliant": reading code cannot establish that."""
    rows = compliance_rows(review)
    if not rows:
        return "Not assessed (the compliance review did not run in this scan)", 0, False
    gaps = sum(c["status"] in ("fail", "partial") for c in rows)
    unknown = sum(c["status"] == "not-verified" for c in rows)
    assessed = any(c["status"] != "not-verified" for c in rows)
    head = f"{gaps} gap(s) found" if gaps else "no gaps visible in the code" if assessed else "nothing could be judged from the code"
    if unknown:
        head += f", {unknown} check(s) cannot be judged from code"
    return head, gaps, assessed


def compliance_areas(review):
    """Per selected rule: its requirements and how far the code meets them. Score = (met + half of partly met) /
    checks that could be judged. The shared privacy controls are listed once, under the first privacy law, and
    count in the score of every privacy law."""
    rows = {c["id"]: c for c in compliance_rows(review)}
    if not rows:
        return []
    out, first_privacy = [], True
    for r in compliance.select(profile_of(review))[0]:
        pack = compliance.PACKS[r["id"]]
        shown = [c[0] for c in pack["checks"]]
        if pack["privacy"] and first_privacy:
            shown, first_privacy = [c[0] for c in compliance.COMMON] + shown, False
        if not shown:
            continue
        got = [rows[c[0]]["status"] for c in compliance.check_list([r]) if c[0] in rows]
        met, partly, not_met, unknown = (got.count(k) for k in ("pass", "partial", "fail", "not-verified"))
        judged = met + partly + not_met
        pct = int(100 * (met + partly / 2) / judged + 0.5) if judged else None
        # "Compliant" needs every check judged and met: one that cannot be seen in code may still be missing
        level = ("Not assessed" if pct is None else "Compliant" if met == judged and not unknown
                 else "Not compliant" if not met and not partly else "Partial compliance")
        out.append({"id": r["id"], "name": AREA_NAME.get(r["id"], r["name"]), "rows": [rows[i] for i in shown if i in rows],
                    "pct": pct, "level": level, "met": met, "partly": partly, "not_met": not_met, "unknown": unknown})
    return out


def overall_level(areas):
    levels = {a["level"] for a in areas if a["pct"] is not None}
    if not levels:
        return "Not assessed"
    return levels.pop() if len(levels) == 1 else "Partial compliance"


def business_rows(profile, e):
    """What the product is, each fact marked as stated or inferred."""
    if not profile:
        return ""
    mark = lambda f: f" <span class='kpi-note'>({'Known' if f['status'] == 'known' else 'Assumed'}{': ' + e(f['evidence']) if f.get('evidence') else ''})</span>"
    rows = [(label, e(profile[k]["value"]) + mark(profile[k]))
            for k, label in (("product", "What it does"), ("industry", "Industry"), ("users", "Who uses it")) if profile[k]["value"]]
    if profile["countries"]:
        rows.append(("Countries", "<br>".join(e(c["name"]) + mark(c) for c in profile["countries"])))
    rows += [(label, e(", ".join(profile[k])) + " <span class='kpi-note'>(Assumed)</span>")
             for k, label in (("roles", "User roles"), ("flows", "Main flows"), ("data", "Sensitive data")) if profile[k]]
    features = [f"{business.SIGNALS[k]}: {'yes' if s['value'] else 'no'} <span class='kpi-note'>({'Known' if s['status'] == 'known' else 'Assumed'})</span>"
                for k, s in profile["signals"].items() if s["value"] is not None]
    if features:
        rows.append(("Features", "<br>".join(features)))
    unknown = [business.SIGNALS[k] for k, s in profile["signals"].items() if s["value"] is None]
    if unknown:
        rows.append(("Not known", "Whether it: " + "; ".join(unknown)))
    return "".join(f"<tr><td>{a}</td><td>{b}</td></tr>" for a, b in rows)


def compliance_section(review, did, e):
    head = compliance_status(review)[0]
    profile = profile_of(review)
    if not profile:
        return f"<p class='empty'>{e(head)}.</p>"
    rules, skipped = compliance.select(profile)

    data = review.get("compliance") or {}
    assessed = f" Assessed on {str(data['assessed'])[:10]}." if data.get("assessed") else ""
    late = " The code has changed since then; the next full scan assesses it again." if data.get("outdated") else ""
    areas = compliance_areas(review)
    if areas:
        bar = lambda a: "-" if a["pct"] is None else (
            f"<svg class='chart' viewBox='0 0 100 10' width='160' role='img' aria-label='{a['pct']} percent'>"
            f"<rect class='track' width='100' height='10' rx='4'/><rect class='meter-fill' width='{a['pct']}' height='10' rx='4'/></svg>")
        out = (f"<p><strong>Result: {overall_level(areas)}.</strong></p>"
               "<div class='table-wrap'><table class='data-table'><thead><tr><th scope='col'>Area</th><th scope='col'>Score</th>"
               "<th scope='col'>Level</th><th scope='col'>Result</th><th scope='col'>Checks</th></tr></thead><tbody>" + "".join(
                   f"<tr><td>{e(a['name'])}</td><td><b>{'-' if a['pct'] is None else str(a['pct']) + '%'}</b></td><td>{bar(a)}</td>"
                   f"<td><b>{a['level']}</b></td><td>{a['met']} met, {a['partly']} partly, {a['not_met']} not met, {a['unknown']} cannot tell</td></tr>"
                   for a in areas) + "</tbody></table></div>"
               "<p class='kpi-note'>Score = (met + half of partly met) / checks that could be judged. Checks that cannot be judged "
               "from the code are left out of the score, so the real level may be lower.</p>")
        for a in areas:
            body = ""
            for c in a["rows"]:
                cls, label = CHECK_STATUS[c["status"]]
                linked = " ".join(link_by(c["findings"], did, e))
                body += (f"<tr><td>{e(c['title'])}</td><td><span class='{'st-' + cls if cls else ''}'><b>{label}</b></span></td>"
                         f"<td>{e(c['evidence'])}{' ' + linked if linked else ''}</td><td>{e(c['fix']) or '-'}</td></tr>")
            out += (f"<h3>{e(a['name'])}</h3><div class='table-wrap'><table class='data-table'><thead><tr><th scope='col'>Requirement</th>"
                    "<th scope='col'>Result</th><th scope='col'>What we saw</th><th scope='col'>What to do</th></tr></thead>"
                    f"<tbody>{body}</tbody></table></div>")
        skipped_rows = "".join(
            f"<tr><td>{e(a['name'])}</td><td>{e(c['title'])}</td><td>{CHECK_STATUS[c['status']][1]}</td><td>{e(c['evidence']) or 'No reason given.'}</td></tr>"
            for a in areas for c in a["rows"] if c["status"] in ("not-verified", "not-applicable"))
        if skipped_rows:
            out += ("<h3>What was not checked, and why</h3><div class='table-wrap'><table class='data-table'><thead><tr><th scope='col'>Area</th>"
                    "<th scope='col'>Requirement</th><th scope='col'>Result</th><th scope='col'>Reason</th></tr></thead>"
                    f"<tbody>{skipped_rows}</tbody></table></div>")
        out += f"<p class='kpi-note'>Based on reading the code only.{e(assessed)}{e(late)} This is not legal advice or a certification.</p>"
    else:
        why = f"<p><strong>Why:</strong> {e(review['compliance_why'])}</p>" if review.get("compliance_why") else ""
        out = f"<p><strong>Result: {e(head)}.</strong>{e(assessed)}{e(late)}</p>{why}"
    out += ("<p>The rules below were chosen from what the project shows, its project file and your answers. "
            "<strong>Applies</strong>: the fact behind it is stated. <strong>Likely</strong>: it is inferred from the code. "
            "<strong>Please confirm</strong>: not enough is known.</p>"
            "<div class='table-wrap'><table class='data-table'><thead><tr><th scope='col'>Rule</th><th scope='col'>Status</th>"
            f"<th scope='col'>Why</th><th scope='col'>What our facts rest on (checked {compliance.CHECKED_ON})</th></tr></thead><tbody>"
            + "".join(f"<tr><td>{e(r['name'])}</td><td><strong>{e(r['state'])}</strong></td><td>{e(r['reason'])}</td><td>{e(r['basis'])}</td></tr>"
                      for r in rules) + "</tbody></table></div>")
    if skipped:
        out += "<h3>Not selected</h3><ul>" + "".join(f"<li>{e(x)}</li>" for x in skipped) + "</ul>"
    return out + ("<p class='kpi-note'>Based on reading the code only. This is not legal advice and not a certification of compliance: "
                  "contracts, processes and policies outside the repository were not seen.</p>")


def render(sr, scan, review, findings, fixed=None, scan_number=1):
    e = lambda s: html.escape(str(s if s is not None else ""))
    meta, summary = scan["meta"], review.get("summary", {})
    if meta.get("root"):  # tool messages quote full paths: a client report must not show this computer's folders
        scan = {**scan, "tools": [{**t, "note": str(t.get("note") or "").replace(meta["root"] + "/", "")} for t in scan["tools"]]}
    shown = [f for f in findings if f["status"] != "false-positive"]
    fp = sum(f["status"] == "false-positive" for f in findings)
    risk = sr.rating(shown, bool(review))
    reviewed = bool(review)
    fixed = fixed or []
    new_n = sum(f.get("hist_status") == "new" for f in shown)
    reopened_n = sum(f.get("hist_status") == "reopened" for f in shown)
    carried_n = sum(bool(f.get("carried")) for f in shown)
    tracked = scan_number > 1  # scan 1 has no earlier scan to compare against: every finding is trivially "new"

    # ---- display ids (SEC-01, QLT-01 ...), numbered in severity order (kept across scans when the
    # caller already assigned one via history.reconcile(); only a fresh project numbers them here) -----
    counters, did = {}, {}
    for f in shown:
        cat = f.get("category", "security")
        if not f.get("did"):
            counters[cat] = counters.get(cat, 0) + 1
            f["did"] = f"{PREFIX.get(cat, 'SEC')}-{counters[cat]:02d}"
        f["title_full"] = f["title"]
        if len(f["title"]) > 110:  # scanners join several advisories into one title; keep lists readable
            f["title"] = f["title"][:107].rsplit(" ", 1)[0].rstrip(",: ") + "..."
        if f.get("id"):
            did[f["id"]] = f["did"]
        f.setdefault("rule", "")
    by_cat = lambda c: [f for f in shown if f.get("category", "security") == c]
    security, quality = by_cat("security"), [f for f in shown if f.get("category", "security") != "security"]
    sev_n = lambda items, k: sum(f["severity"] == k for f in items)
    crit, high = sev_n(security, "critical"), sev_n(security, "high")
    score = score_of(findings)
    _, gaps_n, assessed = compliance_status(review)
    comp = sr.compliance_rating(shown, gaps_n, assessed)
    comp_serious = [f for f in shown if f.get("category") == "compliance" and f["severity"] in ("critical", "high")]
    effort_of = lambda f: (f.get("effort") or DEFAULT_EFFORT.get(f["source"], "")).upper()[:1]
    quick = lambda f: effort_of(f) == "S" and f["severity"] in ("critical", "high", "medium")
    loc = lambda f: f"{f['file']}:{f['line']}" if f.get("file") and f.get("line") else (f.get("file") or "whole project")
    link = lambda f: f"<a href='#f-{e(f['did'])}'>{e(f['did'])}</a>"
    mroots = sr.mobile_roots(meta.get("projects", []))
    in_mobile = lambda f: f.get("mobile") in sr.MOBILE or any(
        d == "." or (f.get("file") or "").startswith(d + "/") or f.get("file") == d for d in mroots)
    category_of = lambda f: (f.get("topic") or CATEGORY.get(f.get("owasp"), "") or
                             ("Secrets" if f["source"] == "gitleaks" else "Code quality" if f.get("category") == "quality"
                              else "Compliance" if f.get("category") == "compliance" else "Other"))

    def groups(items):
        out = {}
        for f in items:
            out.setdefault((f["source"], f.get("rule") or f["title"], f["severity"], f["status"]), []).append(f)
        return list(out.values())

    # ---- charts ------------------------------------------------------------------------------------------
    def bars(rows, width=560, cls="bar-accent", label="Chart"):
        """Horizontal bars. rows: (label, value, css-class-or-None)."""
        if not rows:
            return ""
        mx = max(v for _, v, _ in rows) or 1
        h, parts = 30 * len(rows) + 8, []
        for i, (name, v, c) in enumerate(rows):
            y = 13 + i * 30
            parts.append(f"<g><title>{e(name)}: {v}</title><text class='lbl' x='0' y='{y + 10}'>{e(name[:24])}</text>"
                         f"<rect class='track' x='160' y='{y}' width='336' height='12' rx='4'/>"
                         f"<rect class='{c or cls}' x='160' y='{y}' width='{336 * v / mx:.1f}' height='12' rx='4'/>"
                         f"<text class='val' x='{width}' y='{y + 10}' text-anchor='end'>{v}</text></g>")
        return (f"<svg class='chart' viewBox='0 0 {width} {h}' width='100%' style='max-width:{width}px' preserveAspectRatio='xMinYMin meet' role='img' "
                f"aria-label='{e(label)}'>{''.join(parts)}</svg>")

    sev_chart = bars([(SEV_LABEL[k], sev_n(security, k), f"sev-{SEV_CLASS[k]}") for k in sr.SEVERITIES], label="Findings by severity")
    cat_rows = {}
    for f in shown:
        cat_rows.setdefault(category_of(f), []).append(f)
    cat_chart = bars(sorted(((k, len(v), None) for k, v in cat_rows.items()), key=lambda r: -r[1])[:12], label="Findings per category")
    src_rows = {}
    for f in shown:
        src_rows[f["source"]] = src_rows.get(f["source"], 0) + 1
    src_chart = bars(sorted(((("AI review" if k == "ai" else k), v, None) for k, v in src_rows.items()), key=lambda r: -r[1])[:10],
                     label="Findings by source")

    # ---- sections ----------------------------------------------------------------------------------------
    sections = []  # (id, title, html)

    # Summary
    top = groups([f for f in security + comp_serious if f["severity"] in ("critical", "high") and f["status"] == "confirmed"])
    top = sorted(top, key=lambda g: (sr.SEVERITIES.index(g[0]["severity"]), -len(g)))
    today = "".join(
        f"<li><strong>{e(g[0]['title'].split('. ')[0][:110])}.</strong> "
        f"{e(g[0].get('fix') or g[0].get('detail') or '')[:220]} ({', '.join(link(x) for x in g[:3])}{' and ' + str(len(g) - 3) + ' more' if len(g) > 3 else ''})</li>"
        for g in top[:5])
    paras = lambda t: "".join(f"<p>{e(p)}</p>" for p in str(t or "").split("\n\n") if p.strip())
    # Per-pass notes joined together are not a client summary (the combined one was never written): write it from the findings
    executive = str(summary.get("executive") or "")
    if executive and (summary.get("joined") or len([p for p in executive.split("\n\n") if p.strip()]) > 3):
        serious = [f for f in security if f["severity"] in ("critical", "high")]
        topics = [category_of(f) for f in serious]
        about = sorted(dict.fromkeys(topics), key=lambda t: -topics.count(t))[:3]
        executive = (f"The review reported {crit} Critical and {high} High security findings, mainly about "
                     f"{', '.join(about)}. Fix these before release." if serious
                     else "No Critical or High security finding was reported. Plan the remaining fixes.")
    meter = (f"<svg class='chart' viewBox='0 0 320 12' width='100%' role='img' aria-label='Security score {score} out of 100'>"
             f"<title>Security score: {score} / 100</title><rect class='track' x='0' y='0' width='320' height='12' rx='6'/>"
             f"<rect class='meter-fill' x='0' y='0' width='{3.2 * score:.1f}' height='12' rx='6'/></svg>")
    caption = score_verdict(score, crit, high) if reviewed else (
        "Automated checks only. The AI review did not run, so access-control flaws are not counted and this score is an upper bound.")
    if sr.limited_review(meta, review):
        caption += " This was a limited review, so the real score can be lower. See Scope and method."
    if comp_serious or gaps_n:
        caption += " The score covers security only. Compliance has open problems that it does not count."
    kpi = lambda v, l, n="": f"<div class='kpi'><div class='kpi-value'>{v}</div><div class='kpi-label'>{l}</div><div class='kpi-note'>{n}</div></div>"
    top_risks = review.get("top_risks") or [
        {"title": g[0]["title"].split(". ")[0][:100], "text": g[0].get("detail", "")[:200], "ids": [x["did"] for x in g[:3]]} for g in top[:5]]
    risks_html = "".join(
        f"<li><strong>{e(r.get('title'))}.</strong> {e(r.get('text', ''))} "
        + (f"({', '.join(refs)})" if (refs := link_by(r.get('ids') or [], did, e)) else "") + "</li>" for r in top_risks)
    since_html = ""
    if tracked:
        fixed_list = "".join(f"<li>{e(f.get('title') or '')} <code>{e(loc(f))}</code> <span class='kpi-note'>fixed {e(f.get('fixed_at', ''))}</span></li>" for f in fixed)
        since_html = (f"<p class='kpi-note'>Scan #{scan_number} for this project. "
                      f"{new_n} new finding(s){f', {reopened_n} reopened' if reopened_n else ''} since the last scan"
                      f"{f', {len(fixed)} fixed' if fixed else ''}"
                      f"{f', {carried_n} open from earlier and not checked again in this scan' if carried_n else ''}.</p>"
                      + (f"<details><summary>Show {len(fixed)} fixed since last scan</summary><ul>{fixed_list}</ul></details>" if fixed else ""))
    # badge: the percentage of the first rule that could be judged (GDPR whenever it applies)
    main_area = next((a for a in compliance_areas(review) if a["pct"] is not None), None)
    if main_area:
        word = "Partial" if main_area["level"] == "Partial compliance" else main_area["level"]
        comp_badge = f"{word} ({main_area['name'].split(' (')[0]} {main_area['pct']}%)"
        comp_cls = {"Compliant": "low", "Not compliant": "high", "Partial": "medium"}[word]
    else:
        comp_badge = comp
        comp_cls = ("critical" if comp == "Critical" else "high" if comp == "High" else "medium" if comp == "Moderate" or "gap(s)" in comp
                    else "low" if comp == "Low" else "informational")
    sections.append(("summary", "Executive summary", f"""
<div class="hero"><div><div class="hero-figure">{score}</div><div class="hero-caption">Security score (0 to 100)</div></div>
<div class="meter">{meter}<p><strong>{e(caption)}</strong></p></div>
<div><span class="badge sev-{'critical' if risk == 'Critical' else 'high' if risk == 'High' else 'medium' if risk == 'Moderate' else 'low' if risk == 'Low' else 'informational'}">Overall risk: {e(risk)}</span><br>
<span class="badge sev-{comp_cls}">Compliance: {e(comp_badge)}</span></div></div>
{since_html}
<div class="kpis">{kpi(crit, 'Critical findings', 'Fix before anything else')}{kpi(high, 'High findings', 'Fix before release')}
{kpi(sev_n(security, 'medium'), 'Medium findings', 'Fix soon')}{kpi(sev_n(security, 'low') + sev_n(security, 'info'), 'Low and informational', 'Plan them')}
{kpi(len(quality), 'Compliance and quality findings', f'{len(comp_serious)} compliance finding(s) are High or Critical' if comp_serious else 'Not part of the security score')}
{kpi(sum(quick(f) for f in shown), 'Quick Wins', 'Medium or higher, under 2 hours each')}</div>
{f"<div class='callout'><h3>Do these first</h3><ol>{today}</ol></div>" if today else ''}
{f"<p>{e(brief(executive))}</p>" if brief(executive) else "<p class='empty'>The executive summary was not written (the AI review did not run).</p>"}
<p>This report records <strong>{len(shown)} findings: {sev_n(shown, 'critical')} Critical, {sev_n(shown, 'high')} High, {sev_n(shown, 'medium')} Medium, {sev_n(shown, 'low')} Low and {sev_n(shown, 'info')} Informational</strong>.</p>
{f"<h3>Top risks</h3><ol>{risks_html}</ol>" if risks_html else ''}"""))

    # Risk and legal context
    ctx_rows = review.get("context") or []
    ctx_html = ("<div class='table-wrap'><table class='data-table'><thead><tr><th scope='col'>Data or feature</th><th scope='col'>Why it is sensitive</th>"
                "<th scope='col'>Main findings</th></tr></thead><tbody>" + "".join(
                    f"<tr><td>{e(r.get('name'))}</td><td>{e(r.get('why'))}</td><td>{', '.join(link_by(r.get('ids') or [], did, e))}</td></tr>"
                    for r in ctx_rows) + "</tbody></table></div>") if ctx_rows else ""
    extra = "".join(f"<li><strong>{e(r.get('name'))}:</strong> {e(r.get('text'))}</li>" for r in review.get("legal") or []
                    if isinstance(r, dict))
    if ctx_html or extra:  # nothing to say: the section is left out
        sections.append(("context", "Risk context", f"""<p>The same flaw is worse in some systems than in others. This section says which data the findings put at risk.</p>
{ctx_html}{f'<h3>Legal points to check</h3><p>This is not legal advice.</p><ul>{extra}</ul>' if extra else ''}"""))

    sections.append(("compliance", "Compliance", compliance_section(review, did, e)))

    # Scope and method
    tool_rows = "".join(
        f"<tr><td>{e(t['tool'])}<br><small class='kpi-note'>{e(sr.TOOL_DESC.get(t['tool'], ''))}</small></td><td>{e(t['project'])}</td>"
        f"<td class='st-{e(t['status'])}'>{e(t['status'])}</td><td>{t['count']}</td><td>{tool_note(sr, t, e)}</td></tr>" for t in scan["tools"])
    ai_note = ("Access control, session, injection, SSRF/CSRF and platform checks that scanners cannot see" if reviewed else
               "Did not run (disabled, no source in scope, or it failed). Access control, CSRF, session and SSRF were NOT checked.")
    not_run = [t for t in scan["tools"] if t["status"] in ("skipped", "failed")]
    second = review.get("second_check") or {}
    second_text = (f" A second AI pass tried to disprove {second.get('checked', 0)} of {second['total']} Critical and High findings "
                   f"and changed {second.get('changed', 0)}." if second.get("total") else "")
    gaps = "".join(f"<div class='warn'><strong>Coverage warning.</strong> {e(g)}</div>" for g in sr.coverage_gaps(meta, review))
    if not_run:
        reasons = "".join(f"<li><strong>{e(name)}:</strong> {e(note or 'no reason recorded')}</li>"
                          for name, note in sorted({(t["tool"], t.get("note") or "") for t in not_run}))
        gaps += (f"<div class='warn'><strong>{len(not_run)} check(s) did not run.</strong> Their areas are not proven secure. "
                 f"Why:<ul>{reasons}</ul></div>")
    scope_text = (f"Changes against {meta['base']} ({len(meta['changedFiles'] or [])} files)" if meta["mode"] == "diff"
                  else "Whole repository" if meta["mode"] == "full" else "Dependencies only")
    sev_rows = "".join(
        f"<tr><td><span class='badge sev-{SEV_CLASS[k]}'>{SEV_LABEL[k]}</span></td><td>{e(m)}</td><td>{e(a)}</td></tr>"
        for k, (m, c, a) in sr.SEVERITY_MEANING.items())
    read_n, unread_n = len(review.get("reviewed") or []), (meta.get("ai") or {}).get("unread") or 0
    read_line = (f"<p>AI review read {read_n}{f' of {read_n + unread_n}' if meta.get('ai') else ''} source files.</p>") if read_n else ""
    sections.append(("scope", "Scope and method", f"""{gaps}
<div class="table-wrap"><table class="data-table"><thead><tr><th scope="col">Item</th><th scope="col">What we did</th></tr></thead><tbody>
<tr><td>Project</td><td>{e(meta['project'])} ({e(', '.join(meta['stacks']) or 'stack not detected')})</td></tr>
<tr><td>Branch</td><td>{e((meta.get('branch') or 'not a git repository') + (f" ({meta['commit']})" if meta.get('commit') else ''))}</td></tr>
<tr><td>Scope</td><td>{e(scope_text)}. {e(sr.scan_options(meta))}.</td></tr>
<tr><td>Method</td><td>Static review. Automated scanners plus {'an AI code review that reads the files one by one and checks every finding' if reviewed else 'no AI review in this run'}. The application was not run and no live system was tested.{e(second_text)}</td></tr>
<tr><td>Date</td><td>{e(sr._fmt_date(meta['date']))}</td></tr>
<tr><td>Not included</td><td>Live servers, cloud accounts, database content, DNS, web server settings, load tests and design review.</td></tr></tbody></table></div>
<h3>How we rate a finding</h3><p>We look at two things: how easy the attack is, and how bad the result is.</p>
<div class="table-wrap"><table class="data-table"><thead><tr><th scope="col">Rating</th><th scope="col">Meaning</th><th scope="col">When to fix</th></tr></thead><tbody>{sev_rows}
<tr><td><span class="badge sev-informational">Informational</span></td><td>A note. No direct risk today.</td><td>When you can</td></tr></tbody></table></div>
<p><strong>Confidence.</strong> "Confirmed" means a reviewer read the full code path. "Needs manual test" means it looks wrong but could not be proven by reading, so test it in a running app. "Unverified" means a tool reported it and nobody checked it. Confirmed does not mean the attack was run.</p>
<p><strong>Effort.</strong> S is under 2 hours, M is half a day to 2 days, and L is more than 2 days for one developer. "Quick Win" means Medium or higher with effort S.</p>
<h3>Checks run</h3><div class="table-wrap"><table class="data-table"><thead><tr><th scope="col">Check</th><th scope="col">Project</th><th scope="col">Status</th><th scope="col">Raw results</th><th scope="col">Notes</th></tr></thead><tbody>{tool_rows}
<tr><td>AI code review</td><td>.</td><td class="st-{'ran' if reviewed else 'skipped'}">{'ran' if reviewed else 'skipped'}</td><td>{len(review.get('added', []))}</td><td>{e(ai_note)}</td></tr></tbody></table></div>
{read_line}
<p class="kpi-note">{fp} scanner result(s) were reviewed and dismissed as false positives.{f" {meta['outOfScope']} pre-existing result(s) outside the changed files are excluded." if meta['outOfScope'] else ''}</p>"""))

    # Project snapshot
    routes = review.get("routes") or []
    auth_n = {}
    for r in routes:
        k = r.get("auth") or "none"
        auth_n[k] = auth_n.get(k, 0) + 1
    open_write = lambda r: (r.get("auth") or "none") == "none" and r.get("method", "GET").upper() not in ("GET", "HEAD", "OPTIONS")
    route_html = ""
    if routes:
        route_html = (f"<h3>API routes by login check</h3><p>The review found {len(routes)} route(s). "
                      f"{sum(map(open_write, routes))} write route(s) have no authentication (marked below). A route not listed here was not found.</p>"
                      f"<figure>{bars(sorted(((k if k != 'none' else 'No check', v, None) for k, v in auth_n.items()), key=lambda r: -r[1])[:12], label='API routes by login check')}"
                      "<figcaption class='kpi-note'>Number of routes for each login check</figcaption></figure>"
                      "<details><summary>Show all routes</summary><div class='table-wrap'><table class='data-table'><thead><tr><th>Route</th><th>Auth</th><th>Where</th><th>Note</th></tr></thead><tbody>" + "".join(
                          f"<tr><td><b>{e(r.get('method', '?'))}</b> {e(r.get('path', ''))}</td><td class='{'st-failed' if open_write(r) else ''}'>{e(r.get('auth') or 'none')}</td>"
                          f"<td><code>{e(r.get('file', ''))}{':' + e(r['line']) if r.get('line') else ''}</code></td><td>{e(r.get('note', ''))}</td></tr>"
                          for r in routes) + "</tbody></table></div></details>")
    mobile_html = ""
    if mroots:
        msec = [f for f in security if in_mobile(f)]
        mrows = "".join(
            f"<tr><td>{k}</td><td>{v}</td><td>{n or {'PASS': '-', 'PARTLY CHECKED': 'partly checked', 'NOT CHECKED': 'not checked'}[sr.check_state(k, meta, scan['tools'], review)[0]]}</td></tr>"
            for k, v in sr.MOBILE.items() for n in [sum(sr.mobile_category(f) == k for f in msec)])
        mobile_html = (f"<h3>OWASP Mobile Top 10 (2024) coverage</h3><p>Mobile app detected. Includes rooted-device and jailbreak detection (M7).</p>"
                       f"<div class='table-wrap'><table class='data-table'><thead><tr><th>ID</th><th>Category</th><th>Findings</th></tr></thead><tbody>{mrows}</tbody></table></div>"
                       f"<p class='kpi-note'>{sum(sr.mobile_category(f) is None for f in msec)} mobile finding(s) not mapped to a category. A row with - was checked and nothing was found; it is not proof the area is secure.</p>")
    support = next((t.get("support") for t in scan["tools"] if t["tool"] == "version-support"), None) or []
    words = {"supported": "Supported until {date}", "ending": "Support ends {date}", "ended": "Support ended {date}",
             "unknown": "Not known from the declared version"}
    support_html = ("<h3>Framework versions</h3><div class='table-wrap'><table class='data-table'><thead><tr><th scope='col'>Framework</th>"
                    "<th scope='col'>Declared version</th><th scope='col'>File</th><th scope='col'>Support</th></tr></thead><tbody>" + "".join(
                        f"<tr><td>{e(r['framework'])}</td><td>{e(r['version'])}</td><td><code>{e(r['file'])}</code></td>"
                        f"<td class='{'st-failed' if r['status'] == 'ended' else ''}'>{e(words[r['status']].format(date=r['date']))}</td></tr>"
                        for r in support) + "</tbody></table></div>") if support else ""
    sections.append(("inventory", "Project snapshot", f"""<div class="table-wrap"><table class="data-table"><thead><tr><th scope="col">Part</th><th scope="col">Detail</th></tr></thead><tbody>
<tr><td>Project</td><td>{e(meta['project'])}</td></tr>{business_rows(profile_of(review), e)}<tr><td>Technology</td><td>{e(', '.join(meta['stacks']) or 'not detected')}</td></tr>
<tr><td>Sub-projects</td><td>{e(', '.join(f"{p.get('path')} ({', '.join(p.get('stacks') or [])})" for p in meta.get('projects', [])) or '.')}</td></tr>
<tr><td>AI review coverage</td><td>{len(review.get('reviewed') or [])} source files read in full</td></tr></tbody></table></div>
{support_html}{route_html}{mobile_html}"""))

    # Detailed findings
    def card(g):
        f = g[0]
        many = len(g) > 1
        conf = f.get("confidence") or CONFIDENCE.get(f["status"], f["status"])
        eff = effort_of(f)
        score_lbl = "Quick Win" if quick(f) else (f"Effort {eff}" if eff else "")
        text = " ".join(str(x) for x in (f["did"], f["title"], category_of(f), loc(f), f.get("detail", ""), f.get("id", ""), f.get("source", ""))).lower()
        rows = [("Location", f"<code>{e(loc(f))}</code>" + (f" and {len(g) - 1} more place(s)" if many else "")),
                ("Repository", e(meta["project"])), ("Category", e(category_of(f))), ("Who can use it", e(f.get("who") or "")),
                ("Confidence", e(conf)), ("Risk type", e(", ".join(f["risk_type"]) if isinstance(f.get("risk_type"), list) else f.get("risk_type") or "")),
                ("Effort to fix", (e(EFFORT.get(eff, "")) + (" · <strong>Quick Win</strong>" if quick(f) else ""))),
                ("OWASP Top 10:2025", e(f"{w} {standards.WEB_2025[w]}") if (w := standards.web(f)) else "")]
        for label, key, names in (("OWASP API Top 10:2023", standards.api(f), standards.API_2023),
                                  ("OWASP LLM Top 10:2026", standards.llm(f), standards.LLM_2026)):
            if key:
                rows.append((label, e(f"{key} {names[key]}")))
        if mroots and sr.mobile_category(f) and in_mobile(f):
            rows.append(("OWASP Mobile 2024", e(f"{sr.mobile_category(f)} {sr.MOBILE.get(sr.mobile_category(f), '')}")))
        if f.get("carried"):
            rows.append(("Last check", ("Found in an earlier scan. This review rejected a similar result in this file, which "
                                         "may not be the same one, so it stays open. Check it by hand." if f.get("held") else
                                         "Found in an earlier scan. This scan did not check it again, so it stays open.")
                         + (" The flagged line could not be found again, so no code is shown and the line number "
                            "may be out of date." if f.get("moved_away") else "")))
        if f.get("cwe"):
            rows.append(("CWE", e(f["cwe"])))
        rows.append(("Check ID", e(f"{f['source']}:{f['rule']}".strip(':') + (f" · {f['id']}" if f.get("id") else ""))))
        evidence = "".join(f"<p class='evloc'>{e(x['loc'])}</p><pre><code>{e(x['code'])}</code></pre>" for x in f.get("evidence") or [])
        evidence += f"<p><strong>Not confirmed:</strong> {e(f['evidence_problem'])}</p>" if f.get("evidence_problem") else ""
        evidence += f"<p><strong>Attack path:</strong> {e(f['trace'])}</p>" if f.get("trace") else ""
        fixbox = ""
        if f.get("before") or f.get("after"):
            fixbox = (f"<div class='ba'><div><p class='ba-l'>Before</p><pre><code>{e(f.get('before', ''))}</code></pre></div>"
                      f"<div><p class='ba-l'>After</p><pre><code>{e(f.get('after', ''))}</code></pre></div></div>")
        others = e(f.get("others") or "")
        if many:
            others += ("" if not others else " ") + "Same issue also at: " + ", ".join(e(loc(x)) for x in g[1:9]) + (f" and {len(g) - 9} more" if len(g) > 9 else "")
        body = (f"<h4>What is wrong</h4>{paras(f.get('detail') or f['title_full'])}"
                + (f"<h4>Evidence</h4>{evidence}" if evidence else "")
                + (f"<h4>How an attacker could use it</h4><p><code>{e(f['exploit'])}</code></p>" if f.get("exploit") else "")
                + (f"<h4>Why it matters</h4>{paras(f.get('why') or f.get('note'))}" if f.get("why") or f.get("note") else "")
                + (f"<h4>How to fix</h4>{('<p>' + e(f['fix']) + '</p>') if f.get('fix') else ''}{fixbox}" if f.get("fix") or fixbox else "")
                + (f"<h4>How to check the fix</h4>{paras(f['verify'])}" if f.get("verify") else "")
                + (f"<h4>Other places and notes</h4><p>{others}</p>" if others else ""))
        hist_badge = {"new": " <span class='badge new'>NEW</span>", "reopened": " <span class='badge reopened'>REOPENED</span>"}.get(f.get("hist_status"), "") if tracked else ""
        return (f"<details class='finding' id='f-{e(f['did'])}' data-severity='{SEV_LABEL[f['severity']]}' data-category='{e(category_of(f))}' "
                f"data-area='{AREA.get(f.get('category', 'security'), 'Security')}' data-source='{e('AI review' if f['source'] == 'ai' else f['source'])}' data-text='{e(text)}'>"
                f"<summary><span class='badge sev-{SEV_CLASS[f['severity']]}'>{SEV_LABEL[f['severity']]}</span><span class='fid'>{e(f['did'])}{hist_badge}</span>"
                f"<span class='ftitle'>{e(f['title'])}{f' ({len(g)})' if many else ''}</span><span class='score' title='Effort to fix'>{e(score_lbl)}</span>"
                f"<span class='floc'>{e(loc(f))}</span></summary><div class='finding-body'>"
                + "".join(f"<span id='f-{e(x['did'])}'></span>" for x in g[1:]) + "<dl>"
                + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows if v) + f"</dl>{body}</div></details>")

    def options(attr, label, values):
        return (f"<label><span class='sr'>{label}</span><select data-filter='{attr}' aria-label='{label}'><option value=''>All {label.lower()}</option>"
                + "".join(f"<option value='{e(v)}'>{e(v)}</option>" for v in values) + "</select></label>")
    order = sorted(groups(shown), key=lambda g: (sr.SEVERITIES.index(g[0]["severity"]), g[0].get("category", "security") != "security", g[0]["did"]))
    sources = sorted({"AI review" if f["source"] == "ai" else f["source"] for f in shown})
    filters = ("<div class='filters' role='search'>"
               + options("area", "Areas", sorted({AREA.get(f.get("category", "security"), "Security") for f in shown}))
               + options("severity", "Severities", [SEV_LABEL[k] for k in sr.SEVERITIES if sev_n(shown, k)])
               + options("source", "Sources", sources) + options("category", "Categories", sorted(cat_rows))
               + "<input type='search' id='finding-search' placeholder='Search findings' aria-label='Search findings'>"
               "<span class='finding-count' id='finding-count' aria-live='polite'></span></div>") if shown else ""
    legend = "".join(f"<li><span class='swatch sev-{SEV_CLASS[k]}'></span>{SEV_LABEL[k]}</li>" for k in sr.SEVERITIES)
    sections.append(("findings", "Detailed findings", f"""<div class="grid-2"><figure>{sev_chart}<figcaption class="kpi-note">Security findings by severity</figcaption></figure>
<figure>{src_chart}<figcaption class="kpi-note">Findings by source</figcaption></figure></div>
<figure>{cat_chart}<ul class="legend">{legend}</ul><figcaption class="kpi-note">Findings per category</figcaption></figure>
<p>Click a finding to open it. Security findings start with SEC, compliance findings with CMP and code quality findings with QLT. The code samples show the idea of the fix, so adapt and test them.</p>
{filters}{''.join(card(g) for g in order) or "<p class='empty'>No findings.</p>"}"""))

    # Connections
    chains = review.get("chains") or []
    if chains:
        def node(s, goal=False):
            ref = s.get("ref") or ""
            head = "".join(link_by([ref], did, e))
            return (f"<div class='node{' goal' if goal else ''}'><b>{head}</b>"
                    f"<span>{e(s.get('label', ''))}</span></div>")
        ch_html = "".join(
            f"<h3>{e(c.get('title', 'Attack path'))}</h3><div class='chain'>"
            + "<span class='arrow'>&rarr;</span>".join(node(s) for s in c.get("steps") or [])
            + (f"<span class='arrow'>&rarr;</span>{node({'label': c['goal']}, True)}" if c.get("goal") else "") + "</div>"
            + (f"<p>{e(c['note'])}</p>" if c.get("note") else "") for c in chains)
        sections.append(("connections", "How the findings connect", f"<p>Attackers often use several small problems together. Fix the first box in a row to stop that path.</p>{ch_html}"))

    # Code quality
    if quality:
        qrows = "".join(
            f"<tr><td>{link(g[0])}</td><td><span class='badge sev-{SEV_CLASS[g[0]['severity']]}'>{SEV_LABEL[g[0]['severity']]}</span></td>"
            f"<td>{e(g[0]['title'])}</td><td>{e(effort_of(g[0]) or '-')}</td></tr>" for g in groups(quality))
        sections.append(("quality", "Compliance and code quality", f"""{paras(summary.get('quality'))}<div class="kpis">{kpi(len(quality), 'compliance and quality findings')}
{kpi(sum(f['severity'] in ('critical', 'high') for f in quality), 'High or Critical among them')}</div>
<div class="table-wrap"><table class="data-table"><thead><tr><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Title</th><th scope="col">Effort</th></tr></thead><tbody>{qrows}</tbody></table></div>"""))

    # What is done well
    good = review.get("strengths") or []
    if good:
        sections.append(("good", "What is done well", "<ul class='checklist'>" + "".join(
            f"<li><strong>{e(s.get('title'))}:</strong> {e(s.get('text'))}</li>" if isinstance(s, dict) else f"<li>{e(s)}</li>" for s in good) + "</ul>"))

    # Appendices
    owasp_rows = ""
    for k, v in standards.WEB_2025.items():
        hit = [f for f in security if standards.web(f) == k]
        if any(f["status"] == "confirmed" for f in hit):
            st, note = "FAIL", f"{len(hit)} finding(s): " + ", ".join(link(f) for f in hit[:6])
        elif hit:
            st, note = "PARTIAL", f"{len(hit)} unconfirmed result(s): " + ", ".join(link(f) for f in hit[:6])
        else:
            st, note = sr.check_state(k, meta, scan["tools"], review)
        if k == "A09" and st == "PASS" and any(c["id"] == "P12" and c["status"] == "fail" for c in compliance_rows(review)):
            st, note = "PARTIAL", "The compliance checks found a gap in audit logging and alerting. See Compliance."
        owasp_rows += f"<tr><td>{k}</td><td>{e(v)}</td><td class='st-{st.replace(' ', '-')}'><strong>{st}</strong></td><td>{note}</td></tr>"
    unmapped = sum(not standards.web(f) for f in security)

    def top10(title, names, of):
        """A second list: what was found per row. A row without a finding says how far the review looked."""
        none = "Not checked" if not reviewed else "Partly checked" if sr.limited_review(meta, review) else "No finding reported"
        body = "".join(
            f"<tr><td>{k}</td><td>{e(v)}</td><td>{', '.join(link(f) for f in hit[:8]) if (hit := [f for f in security if of(f) == k]) else none}</td></tr>"
            for k, v in names.items())
        return (f"<h3>{title}</h3><div class='table-wrap'><table class='data-table'><thead><tr><th scope='col'>ID</th>"
                f"<th scope='col'>Category</th><th scope='col'>Findings</th></tr></thead><tbody>{body}</tbody></table></div>"
                f"<p class='kpi-note'>{sum(of(f) is None for f in security)} security finding(s) are not mapped to this list. "
                "No finding reported is not proof that the area is secure.</p>")
    more = ""
    if sr.SERVER_STACKS & set(meta["stacks"]):
        more += top10("OWASP API Security Top 10 (2023)", standards.API_2023, standards.api)
    if ((profile_of(review) or {}).get("signals", {}).get("ai") or {}).get("value") or any(map(standards.llm, security)):
        more += top10("OWASP Top 10 for LLM Applications (2026)", standards.LLM_2026, standards.llm)
    by_type = {key: [] for key, _, _ in FINDING_TYPES}
    for f in sorted(shown, key=lambda f: (sr.SEVERITIES.index(f["severity"]), f["did"])):
        by_type[finding_type(f, category_of(f))].append(f)
    used = [(key, name, what, by_type[key]) for key, name, what in FINDING_TYPES if by_type[key]]
    columns = [k for k in sr.SEVERITIES if k != "info" or sev_n(shown, "info")]
    # the sub-project folder is enough in this table: "shop-web/src/a.ts" of project "shop" reads as "web/src/a.ts"
    prefix = re.compile("^" + re.escape(meta["project"]) + "-", re.I)
    counts = "".join(
        f"<tr><td><a href='#g-{key}'>{name}</a></td>" + "".join(f"<td>{sev_n(items, k) or '-'}</td>" for k in columns)
        + f"<td><b>{len(items)}</b></td></tr>" for key, name, _, items in used)
    listed = "".join(
        f"<h4 id='g-{key}'>{name} ({len(items)})</h4><p class='kpi-note'>{what}</p><div class='table-wrap'><table class='data-table'><thead><tr>"
        "<th scope='col'>ID</th><th scope='col'>Severity</th><th scope='col'>Problem</th><th scope='col'>File</th><th scope='col'>Effort</th></tr></thead><tbody>"
        + "".join(f"<tr><td>{link(f)}</td><td><span class='badge sev-{SEV_CLASS[f['severity']]}'>{SEV_LABEL[f['severity']]}</span></td><td>{e(f['title'])}</td>"
                  f"<td><code>{e(prefix.sub('', loc(f)))}</code></td><td>{e(effort_of(f) or '-')}</td></tr>" for f in items)
        + "</tbody></table></div>" for key, name, what, items in used)
    all_findings = ("<div class='table-wrap'><table class='data-table'><thead><tr><th scope='col'>Type</th>"
                    + "".join(f"<th scope='col'>{'Info' if k == 'info' else SEV_LABEL[k]}</th>" for k in columns)
                    + f"<th scope='col'>Total</th></tr></thead><tbody>{counts}</tbody></table></div>{listed}") if used else "<p class='empty'>No findings.</p>"
    sections.append(("appendix", "Appendices", f"""<h3>A. Checklist status (OWASP Top 10, 2025)</h3><p>PASS: checked, nothing found. PARTIAL: reported by a tool, not confirmed. FAIL: confirmed problem. PARTLY CHECKED: nothing found, but a part was not checked. NOT CHECKED: not part of this run.{' This scan looked only at the changed files.' if meta['mode'] == 'diff' else ''}</p>
<div class="table-wrap"><table class="data-table"><thead><tr><th scope="col">ID</th><th scope="col">Category</th><th scope="col">Status</th><th scope="col">Note</th></tr></thead><tbody>{owasp_rows}</tbody></table></div>
<p class="kpi-note">{unmapped} finding(s) are not mapped to an OWASP category.</p>{more}
<h3>B. All findings</h3>{all_findings}
<h3>C. Words used in this report</h3><div class="table-wrap"><table class="data-table"><thead><tr><th scope="col">Word</th><th scope="col">Meaning</th></tr></thead><tbody>{''.join(f'<tr><td>{e(a)}</td><td>{e(b)}</td></tr>' for a, b in GLOSSARY)}</tbody></table></div>"""))

    # ---- assemble ----------------------------------------------------------------------------------------
    cover_id = f"{re.sub(r'[^A-Za-z0-9]', '', meta['project'])[:5].upper() or 'SCAN'}-{re.sub(r'[^0-9]', '', str(meta['date']))[:8]}-{scan_number:02d}"
    logo = sr.logo_uri()
    brand = f'<img src="{logo}" alt="Zignuts Technolab">' if logo else '<span class="brand-text">Zignuts Technolab</span>'
    toc = "".join(f'<li><a href="#{i}">{e(t)}</a></li>' for i, t in [("cover", "Cover")] + [(i, t) for i, t, _ in sections])
    body = "".join(f'<section id="{i}" class="doc-section"><h2><span class="sec-num">{n:02d}</span>{e(t)}</h2>{h}</section>'
                   for n, (i, t, h) in enumerate(sections, 1))
    cover = f"""<section id="cover" class="doc-section"><h2 class="sr">Cover</h2><div class="cover"><div class="eyebrow">Zignuts Technolab · Confidential</div>
<h1>Security Audit &amp; Code Review</h1><p>Prepared for {e(meta['project'])}</p><p><b>Prepared by: Zignuts Security Intelligence</b></p>
<dl><dt>Audit ID</dt><dd>{e(cover_id)}</dd><dt>Created</dt><dd>{e(sr._fmt_date(meta.get('created') or meta['date']))}</dd>
<dt>Updated</dt><dd>{e(sr._fmt_date(meta['date']))}</dd><dt>Version</dt><dd>{scan_number}</dd><dt>Scope</dt><dd>{e(meta['project'])}</dd>
<dt>Branch</dt><dd>{e((meta.get('branch') or 'not a git repository') + (f" ({meta['commit']})" if meta.get('commit') else ''))}</dd>
<dt>Method</dt><dd>Read-only static review. No live system was tested.</dd></dl>
<p class="confidential">This report shows how the product can be attacked. Share it only with people who need it to fix the problems.</p></div></section>"""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src data:; img-src data:">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Security Audit &amp; Code Review - {e(meta['project'])}</title>
<style>{CSS}</style></head><body><a class="skip" href="#main">Skip to content</a>
<aside class="sidebar" aria-label="Document sections"><div class="brand">{brand}</div><p class="doc-kind">Security Audit &amp; Code Review</p>
<nav><ol class="toc">{toc}</ol></nav><div class="sidebar-actions"><button type="button" id="theme-toggle" aria-pressed="false">Dark mode</button><button type="button" id="print-btn">Export as PDF</button></div></aside>
<main id="main">{cover}{body}
<footer class="page-footer">{e(meta['project'])} · Security Audit &amp; Code Review · {e(cover_id)} · Prepared by Zignuts Technolab · Confidential</footer></main>
<script>{JS}</script></body></html>"""


def link_by(ids, did, e):
    """Links for finding ids. An id that is not in this report (dismissed, or never existed) is left out: no dead links."""
    known = set(did.values())
    return [f"<a href='#f-{e(d)}'>{e(d)}</a>" for d in dict.fromkeys(did.get(i, i) for i in ids) if d in known]


def tool_note(sr, t, e):
    if t["status"] not in ("skipped", "failed"):
        return e(t["note"])
    return (f"<b>Why:</b> {e(t['note'] or 'no reason recorded')}<br><b>Not covered:</b> "
            f"{e(sr.SKIP_IMPACT.get(t['tool'], 'The checks this tool performs were not run.'))}")

"""Which compliance rules to check, from the business profile. Selection is fixed code, not the AI's choice.
`basis` says what each rule's dates and numbers rest on, checked 2026-12-30; a deadline that could not be read
from a source is not stated. None of this is legal advice."""
import json
import re
import sys

CHECKED_ON = "2026-12-30"

# Privacy controls every privacy law asks about in some form: judged once, shared by all of them.
COMMON = [
    ("P1", "Consent", "opt-in before non-essential processing and marketing, no pre-ticked boxes, consent stored and withdrawable"),
    ("P2", "Cookies and tracking", "analytics, ads and tracking SDKs load only after consent"),
    ("P3", "Privacy notice", "a privacy policy linked where data is collected"),
    ("P4", "Access and data export", "a user can obtain their data in a usable format"),
    ("P5", "Account and data deletion", "deletion reaches files, jobs and third parties, not only a soft-delete flag"),
    ("P6", "Correction", "a user can fix their personal data"),
    ("P7", "Retention", "data, logs and uploads are expired or purged"),
    ("P8", "Data minimisation", "only data the feature needs is collected and returned by APIs"),
    ("P9", "Security of personal data", "encryption in transit and at rest, password hashing, access control"),
    ("P10", "Personal data in logs and URLs", "no personal data in logs, error trackers, analytics events or query strings"),
    ("P11", "Third parties and transfers", "which services receive personal data, and where they process it"),
    ("P12", "Audit logs and breach detection", "access to personal data and admin actions are logged; alerting"),
]

NOT_READ = "Dates and deadlines were not checked against a source. Confirm the current law with a lawyer."


def pack(name, basis, *checks, privacy=False):
    return {"name": name, "basis": basis, "checks": list(checks), "privacy": privacy}


PACKS = {
    "gdpr": pack("GDPR / UK GDPR", "Article subjects, the age limit for children and the 72-hour breach deadline read on gdpr-info.eu, an unofficial copy of the text.",
                 ("GDPR1", "Special category data (Art. 9)", "health, biometric, religion and similar data: explicit consent and extra protection"),
                 ("GDPR2", "Children (Art. 8)", "parental consent for online services offered to children under 16 (a country may lower this to 13)"),
                 ("GDPR3", "Breach notification (Art. 33)", "something that would let the team notice a breach and report it within 72 hours"), privacy=True),
    "dpdp": pack("India DPDP Act 2023 and Rules 2025",
                 "Secondary source (Wikipedia): most duties of companies appear to start on 13 May 2027. A child is anyone under 18.",
                 ("DPDP1", "Children under 18", "verifiable parental consent; no tracking or targeted advertising aimed at children"),
                 ("DPDP2", "Breach notification", "a way to tell the Data Protection Board and affected people"), privacy=True),
    "cert-in": pack("India CERT-In directions (April 2022)",
                    "Secondary source (law firm note): report incidents within 6 hours; keep logs 180 days, in India.",
                    ("CERT1", "Incident reporting", "alerting and a documented path to report within 6 hours"),
                    ("CERT2", "Log retention", "system and application logs kept for at least 180 days"),
                    ("CERT3", "Clock synchronisation", "servers synchronise time (NTP)")),
    "jordan": pack("Jordan Personal Data Protection Law (No. 24 of 2023)", NOT_READ,
                   ("JO1", "Sensitive data and transfers abroad", "consent for sensitive data; where data leaves Jordan"), privacy=True),
    "uae": pack("UAE Personal Data Protection Law (Decree-Law 45 of 2021)",
                NOT_READ + " Free zones such as DIFC and ADGM have their own laws.",
                ("AE1", "Transfers abroad", "where personal data leaves the UAE"), privacy=True),
    "saudi": pack("Saudi Personal Data Protection Law", NOT_READ,
                  ("SA1", "Transfers abroad", "where personal data leaves Saudi Arabia"), privacy=True),
    "ccpa": pack("California CCPA / CPRA", NOT_READ + " It applies only above certain business thresholds.",
                 ("CA1", "Opt out of sale or sharing", "a 'do not sell or share' control when data goes to advertisers"), privacy=True),
    "other-privacy": pack("Local data protection law", "No rule set for this country yet. " + NOT_READ, privacy=True),
    "pci": pack("PCI DSS v4.0.1", "Version read from pcisecuritystandards.org. Requirements are summarised, not the full standard.",
                ("PCI1", "Card data handling", "card number and CVV go straight to the payment provider (hosted fields); never stored or logged"),
                ("PCI2", "Payment page scripts", "scripts on payment pages are limited and controlled"),
                ("PCI3", "Access and logging", "strong authentication for staff; access to payment functions is logged")),
    "hipaa": pack("US HIPAA", "45 CFR 164.404 (Cornell LII): tell affected people within 60 days of discovering a breach. "
                  "It applies to covered entities and their business associates.",
                  ("HIPAA1", "Access to health data", "unique users, least privilege, automatic logoff"),
                  ("HIPAA2", "Audit trail", "reads and changes of health data are logged"),
                  ("HIPAA3", "Encryption and vendors", "encrypted in transit and at rest; vendors that receive health data")),
    "health": pack("Local health data rules", NOT_READ,
                   ("H1", "Protection of health data", "stricter access, logging and encryption for health records")),
    "coppa": pack("US COPPA (children under 13)", "The amended rule's compliance date was not checked. " + NOT_READ,
                  ("COPPA1", "Parental consent", "verifiable parental consent before collecting data from children under 13"),
                  ("COPPA2", "Children's data", "no behavioural advertising; limited collection and retention")),
    "eu-ai": pack("EU AI Act", "Secondary source (artificialintelligenceact.eu): banned practices apply since 2 Feb 2025, most other "
                  "rules since 2 Aug 2026, listed high-risk uses from 2 Dec 2027. A later amendment (Regulation (EU) 2026/1744) was "
                  "reported to us but not read, so these dates may have moved.",
                  ("AI1", "Telling people about AI", "users are told when they talk to AI; AI-made content is marked"),
                  ("AI2", "Risk level of the AI use", "uses such as hiring, credit, education or health scoring may be high-risk"),
                  ("AI3", "Human oversight and logs", "people can review and override decisions; AI actions are logged")),
    "accessibility": pack("Accessibility (WCAG 2.2; European Accessibility Act in the EU)",
                          "WCAG 2.2 read from w3.org. Secondary source (Wikipedia): the EAA applies since 28 June 2025; very small firms are exempt.",
                          ("A11Y1", "Text alternatives and names", "images, icon buttons and inputs have accessible names"),
                          ("A11Y2", "Keyboard use", "everything works with a keyboard and focus is visible"),
                          ("A11Y3", "Structure and contrast", "headings, page language, readable colour contrast")),
}

_EU = ("eu eea europe european-union european-economic-area austria belgium bulgaria croatia cyprus czechia czech-republic denmark estonia "
       "finland france germany greece hungary ireland italy latvia lithuania luxembourg malta netherlands holland poland "
       "portugal romania slovakia slovenia spain sweden iceland liechtenstein norway").split()
_UK = "uk united-kingdom great-britain britain england scotland wales northern-ireland".split()
REGIONS = {**{n: "eu" for n in _EU}, **{n: "uk" for n in _UK}, "india": "india", "jordan": "jordan",
           "uae": "uae", "united-arab-emirates": "uae", "emirates": "uae", "dubai": "uae", "abu-dhabi": "uae",
           "saudi": "saudi", "saudi-arabia": "saudi", "kingdom-of-saudi-arabia": "saudi", "ksa": "saudi", "usa": "usa",
           "us": "usa", "america": "usa", "united-states": "usa", "united-states-of-america": "usa", "california": "california"}


def region(name):
    n = "-".join(re.sub(r"\(.*?\)", "", name.lower()).replace(".", "").split())
    return REGIONS.get(n.removeprefix("the-").removeprefix("republic-of-"))


def split_names(name):
    """"EU/EEA" or "Germany and France" as separate countries; a name such as "Trinidad and Tobago" stays whole."""
    parts = [p.strip() for p in re.split(r"/|&|\band\b", name) if p.strip()]
    return parts if any(region(p) for p in parts) else [name]


def select(profile):
    """(rules, not_selected). rules: [{id, name, basis, state, reason}], state = Applies, Likely or Please confirm."""
    countries, signals = (profile or {}).get("countries", []), (profile or {}).get("signals", {})
    found = {}  # region -> (known?, country names)
    others = []
    for c in [{**c, "name": n.strip()} for c in countries for n in split_names(c["name"])]:
        r = region(c["name"])
        if not r:
            others.append(c)
            continue
        for r in ([r] if r != "california" else ["california", "usa"]):
            known, names = found.get(r, (False, []))
            found[r] = (known or c["status"] == "known", names + [c["name"]])
    rules, skipped = [], []

    def add(pid, state, reason):
        rules.append({"id": pid, "name": PACKS[pid]["name"], "basis": PACKS[pid]["basis"], "state": state, "reason": reason})

    def by_region(pid, r):
        if r in found:
            known, names = found[r]
            add(pid, "Applies" if known else "Likely", f"Users in {', '.join(names)} ({'stated' if known else 'assumed from the code'})")

    europe = [found[r] for r in ("eu", "uk") if r in found]
    if europe:  # GDPR and UK GDPR are one rule set here; the EU-only rules below look at "eu" alone
        found["gdpr"] = (any(k for k, _ in europe), [n for _, names in europe for n in names])
    for pid, r in (("gdpr", "gdpr"), ("dpdp", "india"), ("cert-in", "india"), ("jordan", "jordan"), ("uae", "uae"),
                   ("saudi", "saudi"), ("ccpa", "california")):
        by_region(pid, r)
    if "usa" in found and "california" not in found:
        add("ccpa", "Please confirm", "Users in the US: it applies if some are in California")
    if others:
        add("other-privacy", "Please confirm", "Users in " + ", ".join(c["name"] for c in others))
    if not countries:
        add("gdpr", "Please confirm", "No country is known, so GDPR is used as a general privacy baseline")

    def signal(k):
        s = signals.get(k) or {}
        return s.get("value"), s.get("status"), s.get("evidence", "")

    def by_signal(pid, k, what, extra=True):
        value, status, evidence = signal(k)
        if value and extra:
            add(pid, "Applies" if status == "known" else "Likely", f"The product {what}. {evidence}".strip())
        elif value is None and extra:
            add(pid, "Please confirm", f"Not known whether the product {what}")
        else:
            why = ([] if extra else ["no users seen in the country it covers"]) + (
                [f"nothing shows that the product {what}"] if value is False else
                [f"not known whether the product {what}"] if value is None else [])
            skipped.append(f"{PACKS[pid]['name']}: " + ", and ".join(why))

    by_signal("pci", "payments", "takes payments")
    by_signal("hipaa", "health", "handles health data", "usa" in found)
    if signal("health")[0] and "usa" not in found:
        add("health", "Please confirm", "The product handles health data")
    by_signal("coppa", "children", "can be used by children", "usa" in found)
    by_signal("eu-ai", "ai", "has AI features", "eu" in found)
    value, status, evidence = signal("public_web")
    if value:
        add("accessibility", "Likely" if "eu" in found else "Please confirm", f"The product has a public website. {evidence}".strip())
    else:
        skipped.append(f"{PACKS['accessibility']['name']}: no public website seen")
    return rules, skipped


def check_list(rules):
    """[(id, title, look_for)] the AI must answer for these rules."""
    out = list(COMMON) if any(PACKS[r["id"]]["privacy"] for r in rules) else []
    return out + [c for r in rules for c in PACKS[r["id"]]["checks"]]


STATUS_WORDS = {"pass": "pass", "passed": "pass", "fail": "fail", "failed": "fail", "gap": "fail",
                "not-verified": "not-verified", "not-applicable": "not-applicable", "n/a": "not-applicable",
                "missing": "fail", "partial": "partial", "partly": "partial", "partly-met": "partial", "unknown": "not-verified", "cannot-tell": "not-verified"}


def answers(data):
    """{check id: row} for the checks answered with a status that is understood; {} for an unusable answer."""
    rows = data.get("checks") if isinstance(data, dict) else None
    if isinstance(rows, dict):
        rows = [{**(v if isinstance(v, dict) else {"status": v}), "id": k} for k, v in rows.items()]
    out = {}
    for c in rows if isinstance(rows, list) else []:
        if not isinstance(c, dict):
            continue
        word = re.sub(r"[\s_]+", "-", str(c.get("status") or "").strip().lower())
        if word in STATUS_WORDS:
            out[str(c.get("id") or "").strip().upper()] = {**c, "status": STATUS_WORDS[word]}
    return out


def results(profile, data):
    """Every selected check with the AI's answer. One it did not answer is "not-verified", never left out.
    [] when it answered none of them: that is no assessment, not a clean one."""
    got = answers(data)
    checks = check_list(select(profile)[0])
    if not any(cid in got for cid, _, _ in checks):
        return []
    out = []
    for cid, title, _ in checks:
        c = got.get(cid, {})
        ids = c.get("findings") if isinstance(c.get("findings"), list) else []
        out.append({"id": cid, "title": title, "status": c.get("status", "not-verified"),
                    "evidence": str(c.get("evidence") or ("" if c else "The review did not answer this check.")),
                    "fix": str(c.get("fix") or ""), "findings": [str(i) for i in ids[:10]]})
    return out


def prompt(profile, instructions):
    rules = select(profile)[0]
    return (instructions + "\n\n## Rules selected for this product\n\n"
            + "\n".join(f"- {r['name']}: {r['state']} - {r['reason']}" for r in rules)
            + "\n\n## Checks (answer every id)\n\n| id | title | look for |\n|----|-------|----------|\n"
            + "\n".join(f"| {c} | {t} | {l} |" for c, t, l in check_list(rules)))


if __name__ == "__main__":  # for the /secure-review skill: compliance.py <review.json> prints the checks to answer
    from pathlib import Path
    import business
    path = Path(sys.argv[1])
    review = json.loads(path.read_text())
    # the project file counts here as it does for scan.py; the merged profile is kept for the report
    given, scanned = {}, path.parent / "scan.json"
    if scanned.is_file():
        try:
            given = json.loads((Path(json.loads(scanned.read_text())["meta"]["root"]) / business.PROJECT_FILE).read_text())
        except (OSError, ValueError, KeyError, TypeError):
            pass
    review["profile"] = business.build(review.get("profile"), [(business.PROJECT_FILE, given)])
    path.write_text(json.dumps(review, indent=1))
    print(prompt(review["profile"], ""))

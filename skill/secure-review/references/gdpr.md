# GDPR assessment (repo-wide)

Judge from the code only. Never claim the product "is compliant".

## 1. Understand the business and the region

- **Business**: what the product does and who uses it, from README, page text, models, routes, package names.
- **Regions**: cite evidence for each. Signals: shipped locales and translations, currencies, phone and postcode
  formats, time zones, country lists, tax rules (VAT, GST, GSTIN), payment and SMS providers, domain names,
  legal pages, cloud region settings. A language or a developer's time zone alone is weak evidence; say so.
- **Does GDPR apply?** `yes` or `likely` when the product is run from the EU/EEA/UK, offers goods or services to
  people there, or monitors their behaviour there (analytics, profiling). `no` only when the code shows it serves
  other regions exclusively. Otherwise `unknown`. Still run every check below in all cases.
- **Other privacy laws** the region signals point to (for example India DPDP, California CCPA/CPRA, Brazil LGPD).

## 2. Checks (return every one, with these ids)

| id | article | title | look for |
|----|---------|-------|----------|
| G1 | Art. 6, 7 | Consent and lawful basis | opt-in before non-essential processing and marketing, no pre-ticked boxes, consent stored and withdrawable |
| G2 | ePrivacy, Art. 7 | Cookies and tracking | analytics, ads and tracking SDKs load only after consent |
| G3 | Art. 13, 14 | Privacy notice | privacy policy linked where data is collected |
| G4 | Art. 15, 20 | Access and export | a user can obtain their data in a usable format |
| G5 | Art. 17 | Erasure | account and data deletion that reaches files, backups jobs and third parties, not only a soft-delete flag |
| G6 | Art. 16 | Correction | a user can fix their personal data |
| G7 | Art. 5(1)(e) | Retention | data, logs and uploads are expired or purged |
| G8 | Art. 5(1)(c) | Data minimisation | only data the feature needs is collected and returned by APIs |
| G9 | Art. 9 | Special category data | health, biometric, religion, ethnicity, sexual orientation, union, political data: explicit consent and extra protection |
| G10 | Art. 8 | Children | age gate or parental consent when children can use it |
| G11 | Art. 32 | Security of personal data | encryption in transit and at rest, password hashing, access control (use the review findings) |
| G12 | Art. 25, 32 | Personal data in logs and URLs | no personal data in logs, error trackers, analytics events or query strings |
| G13 | Art. 28, 44 | Processors and transfers | third parties that receive personal data, and where they process it |
| G14 | Art. 33 | Breach detection | audit logging of access to personal data, alerting |

`status`: `pass` (the control is in the code, cite it), `fail` (needed here and missing or broken), `not-verified`
(lives outside the code: contracts, policies, hosting), `not-applicable` (say why in `evidence`). Before a `fail`
for something missing, search for it under other names; say what you searched. A back end with no user interface
may get its consent and notice from another repository: that is `not-verified`, not `fail`.

## 3. Reply format

```json
{
  "business": "one or two plain sentences",
  "regions": [{"name": "EU (Germany)", "evidence": "locales/de.json, EUR prices in plans.ts"}],
  "applies": "yes | likely | no | unknown",
  "why": "one sentence",
  "other_laws": ["..."],
  "personal_data": ["email", "home address"],
  "checks": [{"id": "G1", "article": "Art. 6, 7", "title": "Consent and lawful basis", "status": "fail",
              "evidence": "file:line, or what was searched", "fix": "plain-English next step"}]
}
```

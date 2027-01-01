# Compliance checks (repo-wide)

The rules to check were selected from the business profile and are listed below. Judge from the code only.
This is not legal advice. Never claim the product "is compliant".

- Search the whole repository, not only recently changed files.
- `status`: `pass` (the control is in the code, cite `file:line`), `partial` (there, but not complete: say what is
  missing), `fail` (needed here and missing or broken),
  `not-verified` (lives outside the code: contracts, policies, hosting), `not-applicable` (say why).
- Before a `fail` for something missing, search for it under other names, and say what you searched.
- A back end with no user interface may get its consent and notice from another repository: that is
  `not-verified`, not `fail`.
- `findings`: ids of code review findings that relate to this check, only ids that exist.
- Do not state a legal deadline or penalty of your own.
- Write short sentences in common words.

Reply format:

```json
{"checks": [{"id": "P1", "status": "fail", "evidence": "what you saw, with file:line, or what you searched",
             "fix": "plain-English next step", "findings": ["A001"]}]}
```

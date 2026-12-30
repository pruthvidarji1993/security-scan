# Reliability and code quality - every stack

Report with `"category": "quality"`, severity `medium` or lower, and only the few that matter most (at most five
per pass). They are not security findings and do not change the security score.

- Calls to other services (HTTP, database, queue, payment) with no timeout.
- Retries without a limit or backoff, or retries of an action that is not safe to repeat.
- Writes that belong together done without a transaction.
- Errors swallowed (`catch {}`), or a failure reported as success.
- Important flows (money, login, permissions) with no test that you can find. Say where you looked.
- Dead code: exported code or routes that nothing uses, old copies left beside new ones.
- Very long functions that mix many jobs.

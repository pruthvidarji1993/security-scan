# Business logic and money - every stack

Scanners cannot see these. Report only with a traced path: the request, the line that trusts it, what the attacker gets.

- Price, total, tax, discount, currency or plan taken from the client instead of computed on the server.
- Negative, zero, fractional or huge quantity or amount accepted; rounding that can be repeated for gain.
- Coupon, voucher, referral or credit used more than once, stacked against the rules, or used after expiry.
- Double payment or double order: no idempotency key or unique constraint; a retry or double click charges twice.
- Payment marked paid from a browser redirect or client call instead of a verified provider webhook; amount,
  currency and order not compared with what the provider reports; webhook replay accepted.
- Refund or payout larger than the payment, repeated refunds, refund without a role check.
- Status changes not checked against the current state (cancelled to shipped, paid to unpaid, approval skipped).
- Check-then-write on balance, stock, seats or limits without a transaction, row lock or atomic update.
- Limits (trial, quota, per-user maximum, OTP sends) enforced only in the UI.

Rate by money or data at risk. Use `"topic": "Business logic"` and `"api": "API6"` for abuse of a business flow.

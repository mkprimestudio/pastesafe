# Changelog

## v1.0.0 — 2027-01-01

- First release: paste a log, get the same text with secrets replaced by stable placeholders.
- Finds private key blocks, JWTs, provider tokens (Stripe, GitHub, AWS, Slack, Google), Bearer/Basic values, passwords inside URLs, emails, IPv4 addresses, long hex strings and Luhn-valid card numbers.
- Same value gets the same placeholder, so the log stays readable; a map lets you translate an answer back.
- Per-type toggles, copy button, downloadable map. 11 tests on the engine.

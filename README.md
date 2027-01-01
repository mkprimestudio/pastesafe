# pastesafe

**You are about to paste a log into an issue. It has a customer's email and a live Stripe key in it.**

`pastesafe` gives you the same text with those values swapped for stable placeholders, so the log still reads, the support thread still makes sense, and nothing private leaves your machine.

```
2027-01-01T09:12:44Z INFO auth ok user <EMAIL_1> from <IPV4_1>
2027-01-01T09:12:45Z DEBUG calling https://api.stripe.com with key <PROVIDER-TOKEN_1>
2027-01-01T09:12:45Z DEBUG Authorization: Bearer <BEARER_1>
2027-01-01T09:12:46Z ERROR connect <URL-CREDENTIALS_1>/app failed
```

Live: **https://pastesafe.pages.dev/**

## Why this exists

Redacting a log by hand is the step everyone skips at 1am. Find-and-replace loses which value was which, and "just remove the line" throws away the context that made the bug reproducible. Hosted redaction tools want you to upload the log first, which is the exact thing you were trying to avoid.

This runs in one tab. Nothing is uploaded, nothing is stored, and the placeholders are numbered per type so you can still talk about "the second email".

## What it finds

| Type | What counts |
| --- | --- |
| Private key blocks | `-----BEGIN … PRIVATE KEY-----` to `-----END …` |
| JWTs | three base64url segments starting `eyJ` |
| Provider tokens | `sk_live_` / `rk_test_`, `ghp_` / `github_pat_`, `AKIA…`, `xoxb-…`, `AIza…` |
| Bearer / Basic | the credential after the scheme word, scheme kept for readability |
| URL credentials | `scheme://user:password@host` |
| Emails | `someone@example.com` |
| IPv4 | dotted quads, validated per octet |
| Long hex | 32+ hex characters: keys, hashes, session ids |
| Card numbers | 13–19 digits, only when they pass the Luhn check |

Each type has a toggle. The map (placeholder → original) is downloadable so you can translate an answer back locally.

## Use it

Open the page and paste. Or open `index.html` directly: no build, no dependency, no network call.

As a module:

```js
const { scan, restore } = require('./logic.js');
const result = scan('user bob@example.com from 10.4.7.19');
result.output;            // 'user <EMAIL_1> from <IPV4_1>'
restore(result.output, result.map); // back to the original
```

## Limitations, honestly

- It is pattern matching, not entropy analysis: a password with no recognisable shape (`correcthorsebatterystaple`) is not detected, and neither is a name or an address.
- Phone numbers, IBANs and national ID numbers are not detected yet.
- IPv6 is not detected yet.
- The Luhn check keeps false positives down on card numbers, but a random 16-digit order id can still look like one; use the toggle if that bothers you.
- The map is the secret: if you download it, it holds the original values in plain text. Keep it local.

## Tests

```bash
npm test
```

Eleven tests: stable placeholders for repeats, distinct numbers for distinct values, provider tokens and JWTs, Bearer and URL credentials, Luhn-only card detection, hex length threshold, whole private-key blocks, no double-scrubbing of overlaps, per-type toggles, round-trip `restore`, and clean text staying untouched.

## License

MIT, see [`LICENSE`](LICENSE). Built by [Mohamed Kamal](https://github.com/mkprimestudio).

---

<div dir="rtl">

## بالعربي

**قبل ما تلزق لوج في issue، فيه إيميل عميل ومفتاح Stripe حقيقي جواه.**

`pastesafe` بيديك نفس النص بس بالقيم الحسّاسة متبدّلة بـplaceholders ثابتة زي `<EMAIL_1>` و`<IPV4_1>`، فاللوج يفضل مفهوم ومفيش حاجة خاصة تطلع من جهازك.

- بيمسك: بلوكات المفاتيح الخاصة، JWT، توكنات Stripe/GitHub/AWS/Slack/Google، قيم Bearer وBasic، باسوردات جوه الـURL، الإيميلات، عناوين IPv4، النصوص الست عشري الطويلة، وأرقام الكروت (بعد فحص Luhn).
- نفس القيمة بتاخد نفس الـplaceholder، وفي خريطة تنزّلها ترجّع بيها أي إجابة.
- كل نوع ليه مفتاح تشغيل/إيقاف، والصفحة كلها شغالة في التاب، مفيش رفع ولا تخزين.

**اللينك:** https://pastesafe.pages.dev/

</div>

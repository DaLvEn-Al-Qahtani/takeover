# takeover

![tests](https://github.com/DaLvEn-Al-Qahtani/takeover/actions/workflows/tests.yml/badge.svg)

Detect **subdomain-takeover** risk: a DNS record that still points at a third-party service (GitHub Pages, S3, Heroku, Azure, Shopify, Zendesk, Fastly, Netlify, and ~20 more) where the underlying resource has been **deleted and can be re-claimed by anyone**. Whoever re-claims it then serves content on *your* subdomain.

For each host, `takeover`:
1. follows the **CNAME chain**,
2. matches it against known takeover-able services,
3. fetches the page and checks whether it shows that service's **"unclaimed resource"** fingerprint.

| Verdict | Meaning |
|---|---|
| **vulnerable** | Points at a known service showing its unclaimed page (or a dangling CNAME to one) — confirm and fix now |
| **potential** | A service with known false positives matched — **verify manually** |
| **dangling** | Has a CNAME but no longer resolves — remove the stale record |
| **clean** | No takeover signal |

> ⚠️ **Authorised use only.** Check domains **you own or are explicitly authorised to test**. takeover makes DNS lookups and one HTTP GET per host. A `vulnerable` verdict is a **lead to confirm by hand**, never proof — fingerprints go stale and services change their pages.

## Install

```bash
pip install git+https://github.com/DaLvEn-Al-Qahtani/takeover
# optional but recommended — lets it read the CNAME even when the name no longer resolves:
pip install "takeover[dns] @ git+https://github.com/DaLvEn-Al-Qahtani/takeover"
```

Python 3.10+. Works with the standard library alone; [dnspython](https://www.dnspython.org/) improves dangling-record detection.

## Usage

```bash
takeover blog.example.com
takeover -l subdomains.txt --only-risky          # scan a list, show only risks
subfinder -d example.com -silent | takeover --only-risky   # pipe from a subdomain finder
takeover -l subs.txt -f json --fail-on-risky     # CI / automation
```

```
VULNERABLE blog.example.com [GitHub Pages]
           CNAME: blog.example.github.io
           GitHub Pages returned its unclaimed-resource page while DNS still points at it.
           -> Re-claim the resource on GitHub Pages or remove the DNS record.
POTENTIAL  cdn.example.com [Amazon CloudFront]
           -> Manually verify whether the Amazon CloudFront resource is claimable.
CLEAN      www.example.com
```

Reads hosts from arguments, `--list FILE`, or stdin — so it drops straight into a recon pipeline after a subdomain-enumeration tool.

### Options

| Option | Description |
|---|---|
| `-l, --list FILE` | Hostnames, one per line (`#` comments allowed) |
| `--only-risky` | Only print vulnerable/potential/dangling |
| `--delay SECONDS` | Delay between hosts (default 0.2) |
| `--fail-on-risky` | Exit 2 if any host is vulnerable/potential |
| `-f text\|json`, `--timeout`, `-k`, `--no-color` | |

Fingerprints are a condensed subset of the community [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) project.

## Development

```bash
python -m unittest discover -s tests -v
```

Tests run fully offline (detection logic is separated from DNS/HTTP).

---

## بالعربي

**takeover** تكشف خطر **الاستيلاء على النطاقات الفرعية**: سجل DNS لا يزال يشير لخدمة خارجية (GitHub Pages و S3 و Heroku و Azure وغيرها) لكن المورد نفسه انحذف ويقدر **أي أحد يعيد حجزه** ويخدم محتواه على نطاقك الفرعي.

لكل نطاق: تتبع سلسلة CNAME، تطابقها مع الخدمات المعروفة، وتفحص إذا كانت الصفحة تعرض بصمة "مورد غير محجوز".

النتائج: **vulnerable** (خطر مؤكد، صلّحه الحين)، **potential** (يحتاج تأكيد يدوي)، **dangling** (سجل DNS قديم شيله)، **clean**.

> ⚠️ **للاستخدام المصرّح به فقط.** افحص النطاقات اللي تملكها أو عندك إذن مكتوب باختبارها. نتيجة `vulnerable` دليل تتأكد منه يدوياً، مو إثبات نهائي.

تقرأ النطاقات من الأوامر أو `--list` أو stdin، فتدخل مباشرة في سلسلة أدوات الاستطلاع بعد أداة تعداد النطاقات الفرعية.

```bash
python -m takeover -l subdomains.txt --only-risky
```

## License

MIT. Fingerprints adapted from can-i-take-over-xyz (CC-BY).

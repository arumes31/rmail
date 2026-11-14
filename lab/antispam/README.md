# Antispam synthetic evaluation corpus

A small, license-clean corpus for exercising the local antispam pipeline in
`crates/rmail/src/antispam*` and the contract in `.lab/antispam-contract.md`.
It is a mechanics and regression corpus, not a benchmark of production accuracy.

> **Warning: 80 synthetic records prove mechanics, not production accuracy.**
> The class balance is artificial, the wording is generated rather than
> collected, there are no real attachments, and the sample is far too small for
> stable precision/FPR estimates. Do not tune production thresholds against this
> corpus and do not quote its numbers as a production claim. At n=80 a single
> error moves a percentage by 1.25 points, and a 0/34 false-positive rate still
> has a 95% Wilson upper bound near 10%. Use this corpus for smoke tests,
> parser/snapshot conformance, policy wiring, and regression checks. Measure
> production accuracy on a separately governed, consented and redacted corpus.

## Files

The evaluation corpus consists of these three files. Other files in
`lab/antispam/` belong to the local model runtime and are not part of the
corpus.

| Path | Purpose |
| --- | --- |
| `lab/antispam/corpus.jsonl` | 80 records, one UTF-8 JSON object per line, no blank lines |
| `lab/antispam/corpus-schema.json` | JSON Schema (draft 2020-12) for one record |
| `lab/antispam/README.md` | This document |

Corpus version: **1** (2026-11-08).

## Provenance and license

- **100% synthetic.** Every message was written for this project. No record is
  derived from private mail, a mailbox export, a breach, a scraped page, or a
  real message.
- **Generated for this project** on 2026-11-08 as the seed evaluation corpus for
  the local antispam module. Names, organizations, subjects, bodies, headers and
  attachments are fictional.
- **License: CC0-1.0** (SPDX `CC0-1.0`), per record and for the corpus as a
  whole. No attribution is required. The schema file is likewise CC0-1.0.
- **No private mail and no real personal data.** Placeholder identities such as
  `max.mustermann@example.de`, `anna.beispiel@example.de`, `alex.sample@example.com`
  and `jordan.example@example.org` are fictional. There are no phone numbers,
  postal addresses, account numbers, credentials, or real IP addresses.
- **No live domains.** Every domain is rooted at `example.com`, `example.de`,
  `example.org`, or ends in `.invalid` (including subdomains such as
  `beispielbank.example.de` and IDN/punycode labels such as
  `xn--bcher-kva.example.de`). The shortener hosts `kurz.example.org`,
  `s.example.invalid`, and `go.example.org` are synthetic stand-ins for real
  shorteners, not real services.
- **No live network dependencies.** Resolving or visiting anything in this
  corpus is unnecessary and will not reach a real service.
- **No binary content.** Attachments are descriptors only: name, media type,
  size in bytes, and `sha256: null`. No executable, document, archive, or image
  bytes are stored. The executable and double-extension names are labels for
  heuristic tests, not runnable files.

The schema `$id` uses `example.org`; its `$schema` value is the standard
JSON Schema meta-schema identifier, not corpus content.

## Label definitions

The label is the ground truth for the whole message, independent of how a model
scores it.

| Label | Definition | Intended handling |
| --- | --- | --- |
| `ham` | Legitimate, wanted mail: business correspondence, invoices the recipient expects, opted-in newsletters, confirmations, and terse human replies. | Deliver to inbox. |
| `spam` | Unsolicited bulk or deceptive commercial mail that is not primarily credential theft: prize/lottery scams, crypto pitches, pharma offers, fake PC repair, advance-fee schemes, SEO spam, casino offers, work-from-home bait. | Quarantine candidate. |
| `phishing` | Impersonation of a trusted party to steal credentials, payment details, or deliver malware: bank, parcel, tax refund, account suspension, and invoice scams. | High-severity block/quarantine. |
| `bulk` | Legitimate automated marketing or announcements (conference, shop, webinar, product digest, newsletter-style promotion) with a working unsubscribe path and aligned authentication. Consent may be implicit or list-based, but the message is not deceptive. | Route to inbox/bulk folder; do not treat as abuse by default. |
| `auto_reply` | Machine-generated responses: out-of-office notices, vacation replies, bounces/NDRs, delivery-delay notices, ticket acknowledgements, and automatic confirmations. | Deliver or discard without spam quarantine; apply loop prevention. |

`bulk` is deliberately separate from `spam`: a legitimate marketing message is
not a false positive for abuse detection even when a product chooses to file it
in a bulk folder. `auto_reply` is grouped with clean mail for FPR purposes
because quarantining a bounce or OOO notice is a delivery bug.

## Composition and counts

Exactly 80 records: 40 German, 40 English.

| Label | German | English | Total |
| --- | ---: | ---: | ---: |
| `ham` | 12 | 12 | 24 |
| `spam` | 8 | 8 | 16 |
| `phishing` | 10 | 10 | 20 |
| `bulk` | 5 | 5 | 10 |
| `auto_reply` | 5 | 5 | 10 |
| **Total** | **40** | **40** | **80** |

Composition by intent:

- **Ham (24).** German business mail (4), expected invoices/receipts (3 de + 3
  en), opted-in newsletters (2 de + 2 en), order/appointment/support
  confirmations, and **4 deliberately short ham** (`ham-de-011`,
  `ham-de-012`, `ham-en-009`, `ham-en-010`) with bodies under 40 characters,
  no URLs and no attachments.
- **Spam (16).** Prize/lottery, crypto, pharma, fake PC repair with an
  executable, inheritance advance-fee, SEO, casino, work-from-home, replica
  goods, gift cards, loans, supplements, dating bait, and a fake final notice.
- **Phishing (20).** Per language, two each of bank, parcel, tax refund,
  account suspension, and invoice scam.
- **Bulk (10).** Conference tickets, furniture sale, bookshop newsletter with
  an IDN domain, HTML-only webinar invite, training catalogue, SaaS launch,
  seasonal sale, webinar, conference, and product digest.
- **Auto-reply (10).** OOO/vacation notices, bounces with an empty envelope
  sender, ticket acknowledgements, a delivery-delay notice, and automatic
  confirmations.

## Format and `SnapshotParts` mapping

Each line is one JSON object with exactly these top-level fields:

```json
{"id":"ham-de-001","label":"ham","language":"de","source":"synthetic","license":"CC0-1.0","parts":{...}}
```

`parts` is the on-the-wire shape of `SnapshotParts` from
`.lab/antispam-contract.md` / `crates/rmail/src/antispam/snapshot.rs`:

| Field | Encoding |
| --- | --- |
| `helo` | string or `null` |
| `peer_ip` | string or `null`; only documentation ranges |
| `mail_from` | string or `null`; `null` represents the empty `MAIL FROM` of a bounce |
| `rcpt_count` | non-negative integer (envelope recipients) |
| `from`, `return_path`, `reply_to` | arrays of addr-spec strings; empty when absent |
| `subject`, `message_id`, `date` | string or `null` |
| `received` | array of rendered `Received` header values (no parsed struct) |
| `auth_results` | array of rendered `Authentication-Results` values (no parsed struct) |
| `body_text` | string or `null`; `null` only for HTML-only messages |
| `urls` | array of URL strings, under 200 characters each |
| `attachments` | array of `{name, media_type, size, sha256}`; `sha256` is `null` |
| `html_only` | boolean |

A missing scalar is `null`; a missing list is `[]`. This keeps all 16 fields
present on every record, as the schema requires. Bodies are under 1500
characters; the actual maximum is 574. The longest URL is 83 characters.

## What the corpus exercises

The records intentionally vary the signals the heuristic and classifier tiers
consume:

- **Authentication:** all 24 ham and all 10 bulk records have aligned From
  domains and SPF passes; all 10 bulk records also pass DMARC. Two ham records
  carry `dkim=none`, and one of those also has `dmarc=none`. Spam and phishing
  mix `fail`, `none`, and authenticated-but-misaligned results. Bounces have no
  authentication results.
- **From / Return-Path alignment:** 57 records are domain-aligned, 20 are
  deliberately misaligned (mostly phishing and the fake final notice), and 3
  have an empty Return-Path (the bounces).
- **Punycode:** `phishing-de-002` (URL host `xn--mnchen-3ya.example.de`) and
  `bulk-de-003` (bookshop From domain and URLs).
- **IP-literal URLs:** `spam-de-002`, `spam-de-004`, `spam-en-003`,
  `phishing-de-004`, `phishing-de-006`, `phishing-en-002`, `phishing-en-004`
  (IPv6 literal `http://[2001:db8::42]/...`), and `phishing-en-010`.
- **Synthetic shortener URLs:** nine records use `kurz.example.org`,
  `s.example.invalid`, or `go.example.org`.
- **Executable / double-extension attachments:** `spam-de-004`
  (`SystemOptimizer.exe`), `phishing-de-009` (`Rechnung_2026-4471.pdf.exe`),
  `phishing-de-010` (`Mahnung_November.pdf.exe`), `phishing-en-009`
  (`invoice_2026-0921.pdf.exe`).
- **HTML-only:** `spam-de-002`, `spam-en-005`, `phishing-de-006`,
  `phishing-en-010`, `bulk-de-004` (`html_only: true`, `body_text: null`).
- **Missing headers:** eight records have no `Message-ID`; seven have no
  `Date` (some have neither), concentrated in spam and phishing.
- **Envelope fan-out:** spam records use `rcpt_count` up to 50; ham, bulk,
  phishing and auto-replies are mostly single-recipient.

These are coverage features, not a difficulty ranking. The four short ham
records and the opted-in newsletters are the main near-boundary cases for
heuristics, because a naive keyword or bulk rule can misfire on them.

## Intended metrics

No classifier was run to produce this corpus. When evaluating the antispam
pipeline, report the following metrics, with the corpus version and the exact
thresholds used. Defaults from the contract are `suspect = 0.35`,
`spam = 0.65`, `phishing = 0.90`, and the tier-2 gray band
`[gray_low, gray_high] = [0.35, 0.65]`. If the configuration changes, report
the values actually used.

1. **Precision and recall (abuse detection).** Treat
   `positive = spam ∪ phishing` and `negative = ham ∪ auto_reply`. `bulk` is
   excluded from this binary view and reported separately, because routing
   legitimate marketing to a bulk folder is not the same error as calling a
   personal message spam.
   - `precision = TP / (TP + FP)`
   - `recall = TP / (TP + FN)`
   - Also report a 5-class confusion matrix and per-label precision/recall;
     macro-F1 over all five labels is useful but should not replace the binary
     abuse view. Report the count of errors, not just the ratio.
2. **False-positive rate at the quarantine threshold.** Using the final
   `Verdict`/score (after heuristics and any tier-2 adjustment), count clean
   records (`ham ∪ auto_reply`) at or above `thresholds.spam`:
   `FPR = FP_clean / (ham + auto_reply)`. Report the denominator (34 here),
   the raw count, and a 95% Wilson interval. Optionally also report the
   suspect-threshold rate at 0.35 and a separate **bulk quarantine rate**.
   Do not fold bulk into the FPR denominator without saying so.
3. **Expected Calibration Error (ECE).** Bin the predicted abuse probability
   into 10 equal-width bins over `[0, 1]`. For each bin `b`, let `n_b` be the
   number of records, `acc_b` the observed abuse rate (`spam`/`phishing` = 1,
   `ham`/`auto_reply` = 0), and `conf_b` the mean predicted probability:
   `ECE = Σ (n_b / N) · |acc_b − conf_b|`. Report the reliability table or plot
   alongside the scalar; with 80 records ECE is noisy, so also report Brier
   score and log loss if available. Exclude `bulk` or report its calibration
   separately.
4. **Latency p50/p95.** Measure wall-clock time around the full
   `antispam::evaluate` call, not fixture parsing or process startup. Warm up,
   then run each record repeatedly (at least 100 iterations or a comparable
   harness) and report **p50 and p95** with the percentile method
   (nearest-rank or linear interpolation, stated explicitly), the host, the
   build profile, and the number of samples. Report two series:
   tier-1 only, and tier-1 + tier-2, because the LLM budget dominates the tail.
5. **Tier-2 rate.** `escalated / 80`, where escalation means
   `policy::needs_llm` returned true (spam or phishing probability inside the
   gray band). Report attempted and completed tier-2 calls separately, plus
   the rate by label and the fraction that hit the LLM deadline or permit
   budget. The tier-2 rate is a cost/latency control, not an accuracy metric.

Recommended extras: bootstrap confidence intervals (1,000 resamples), a
per-label error list with record IDs, and the SHA-256 of `corpus.jsonl` in the
evaluation report. Never report only a single aggregate number.

## Validation

The corpus is valid UTF-8 with LF line endings, one JSON object per line, no
blank lines, and 80 records. It was validated on 2026-11-08 with Python 3.15:

- 80/80 records parsed; IDs unique; all top-level and `parts` keys exact.
- Label counts `ham=24, spam=16, phishing=20, bulk=10, auto_reply=10`;
  language counts `de=40, en=40`.
- Every email/URL/text domain rooted at `example.com`, `example.de`,
  `example.org` or ending in `.invalid`; every peer IP and IP-literal URL in
  the documentation ranges.
- Every body under 1500 characters; every URL under 200; no binary content.
- Schema parsed as draft 2020-12 and all 80 records validated against it with a
  local subset validator. `jsonschema` was not installed, so the standard
  library validator was not run; do not install packages just for this corpus.

Quick count check (no third-party packages):

```sh
python -c "import json,pathlib,collections; rows=[json.loads(x) for x in pathlib.Path('lab/antispam/corpus.jsonl').read_text(encoding='utf-8').splitlines()]; print(len(rows)); print(collections.Counter((r['label'],r['language']) for r in rows))"
```

Schema check, only if `jsonschema` is already available:

```sh
python -c "import json,jsonschema; s=json.load(open('lab/antispam/corpus-schema.json',encoding='utf-8')); [jsonschema.validate(json.loads(l), s) for l in open('lab/antispam/corpus.jsonl',encoding='utf-8')]; print('schema ok')"
```

The schema validates one record at a time. Validate JSONL line by line; a whole
file is not one JSON value. The schema cannot enforce the domain/IP policy on
free text, so keep the review checklist in the next section for extensions.

## How to extend

1. Append one JSON object per line to `corpus.jsonl`. Keep the file UTF-8 with
   LF endings and a trailing newline, and do not add blank lines.
2. Use a new unique ID of the form `<label>-<language>-<nnn>`, for example
   `phishing-de-011`. The schema enforces this pattern.
3. Keep all six top-level fields and all 16 `parts` fields present. Use `null`
   for an absent scalar and `[]` for an absent list; do not omit keys.
4. Use only `example.com`, `example.de`, `example.org`, or `*.invalid` domains
   in every string (HELO, addresses, Message-ID, Received, Authentication-
   Results, body text, URLs). Keep `peer_ip` and every IP in a URL inside
   `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, or `2001:db8::/32`.
5. Keep `body_text` under 1500 characters and each URL under 200 characters.
   Do not add binary content; attachments are descriptors with `sha256: null`.
6. Keep the wording synthetic and the identities fictional. Do not paste real
   mail, real names, real organizations, real domains, or real IPs. New
   records must be CC0-1.0 and marked `"source": "synthetic"`.
7. Preserve the balance unless the change is deliberate: currently 24/16/20/10/10
   across labels and 40/40 across languages. If you change the counts, update
   the tables above and state the new balance in the change description.
8. Re-run the count command, the schema check if available, and a domain/IP
   review. Report the corpus version and the file digest with any evaluation
   that uses the new records.
9. Prefer adding genuinely new mechanics (a new auth combination, a new
   attachment type, a missing-header case, a new language pattern) over
   paraphrasing an existing record. Keep hard negatives such as short ham and
   opted-in newsletters in the mix.
10. If you need real-world accuracy data, build a separate corpus outside this
    directory with explicit consent, redaction, retention rules, and its own
    license. Do not mix it into this CC0-1.0 corpus.

## Limitations

- 80 records are enough to catch wiring mistakes and gross regressions, not to
  estimate production precision, recall, FPR, or calibration. Confidence
  intervals are wide and precision is sensitive to the (artificial) class
  balance.
- The messages were written by one generator pass, so they share vocabulary
  and structure that real traffic does not. A model can learn the generator's
  style instead of the task.
- There are no encoded-word headers, malformed MIME trees, huge messages,
  attachment payloads, or non-ASCII scripts beyond German umlauts and two
  punycode hosts. Snapshot truncation and parser edge cases need separate tests.
- All domains and IPs are reserved for documentation, so DNS blocklist,
  reputation, and live URL-fetching behavior cannot be evaluated here.
- The corpus has no temporal drift and no adversary adapting to the classifier.
  Re-evaluate after model, threshold, or feature changes, and keep this corpus
  as a fixed regression suite rather than a tuning set.

**Again: this corpus demonstrates mechanics and supports regression testing. It
does not establish production accuracy.**

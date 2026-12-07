# Epaphras

**DMARC reports and bounces, read for you and explained in plain language.**

A small service that watches the mailboxes your DMARC aggregate reports and
your bounces go to, reads them, and emails you a readable digest that says
what, if anything, you need to fix — with a short, jargon-free summary on top
for people who don't manage email systems. It reports for any domain: DMARC
reports carry their domain, and bounces are filed under the domain the
original email was sent from, so one instance can watch several mailboxes
for several domains.

*The name: Epaphras was the faithful messenger who brought Paul a report on
how things stood in Colossae (Colossians 1:7–8). This one brings you the
report on how your domain's email stands.*

Python 3.10+ standard library only — no third-party dependencies.

**No AI.** epaphras does not use AI or language models to read your reports or
write the digest. Reports are parsed as XML, and every finding and
recommendation comes from fixed, readable rules in
[epaphras/analyze.py](epaphras/analyze.py). The same reports (and reverse-DNS
answers) always produce the same digest, and your report data never leaves
your machine — the only outbound connections are to your own mail server and
reverse-DNS lookups of the sending IPs (turn those off with `RDNS=0`).

## What the digest contains

- **In short** (at the top, for non-technical readers such as directors or
  owners): a coloured status — *All good*, *Working fine, with a suggested
  improvement*, or *Something needs attention* — then a few plain sentences
  with no jargon or IP addresses: how many emails sent in your name checked
  out, whether anyone is impersonating you, whether any of your own email is
  having trouble, how strong your protection is, and who (if anyone) needs to
  do something. Everything below it is labelled as detail for whoever manages
  your email.
- **Headline per domain**: messages seen, % passing DMARC, failures, the policy
  receivers saw.
- **What to do**: findings ranked ACTION / REVIEW / FYI, each with an
  explanation and concrete steps. For example:
  - a known sending service (Brevo, SendGrid, Mailchimp, Google, Microsoft 365,
    MXroute, …) whose mail fails DMARC because it isn't signing with your
    domain's DKIM;
  - mail that passes only on SPF (no DKIM) — it will fail once forwarded;
  - a DKIM signature for your domain that fails to verify (wrong/rotated key);
  - unauthenticated mail claiming to be from your domain (spoofing, or a
    sender you forgot to authorise);
  - forwarded / mailing-list mail (usually nothing to do);
  - mail quarantined or rejected by receivers;
  - policy advice: when it's safe to move from `p=none` to `quarantine` and
    `reject`, `pct` below 100, unprotected subdomains.
- **Sending sources**: each source (grouped by provider, using reverse DNS and
  the authenticated domains) with DMARC / aligned-DKIM / aligned-SPF rates.
- **Reports** received, duplicates skipped, files that couldn't be read.
- Attachments: a CSV of every record and the original report files.

Forensic (failure, `ruf`) reports are recognised and listed as action items.

### Bounces

With `BOUNCES=1` (the default), bounces in a watched mailbox are read too:
standard delivery status notifications (RFC 3464) and the plain-text bounces
some servers (e.g. Exim) send. Each failed recipient is filed under the
domain that sent the original email and sorted into:

- **Problems with how we send** (ACTION) — the receiver couldn't verify the
  sender (SPF/DKIM/DMARC, reverse DNS), the sending server is on a blocklist
  (Spamhaus, Microsoft's, …, named when the refusal says), mail refused as spam
  or by policy, or throttled for volume. These affect everyone at that
  receiver, so they're grouped by receiver (Gmail, Microsoft, Yahoo, …).
- **Addresses to remove** (REVIEW) — the address or its domain doesn't
  exist, or the mailbox is disabled. Listed with how many times each address
  has bounced before.
- **Full mailboxes and delays** (FYI) — temporary failures the sending
  server is still retrying.

The "In short" section says the same without jargon, and `bounces.csv` lists
every bounce with the receiver's full message. Out-of-office replies and
delivery confirmations are set aside (counted in the notes, then handled
like a report email, per `PROCESSED_ACTION`).

## How it works

1. Every `POLL_INTERVAL_SECONDS` it logs in over IMAP and reads messages it
   hasn't handled yet (tracked by UID in SQLite, so read/unread state in your
   mail client doesn't matter).
2. Report files are found by content (gzip/zip/XML magic bytes), whether they
   are attachments, the whole body of the message (common for reports sent
   directly by receivers), or inside a forwarded message.
3. Reports are stored once, keyed by reporter + report ID — reporters that
   resend the same report don't produce duplicates.
4. Once a message's reports (or bounce) are saved, it is marked read and then
   kept, moved to `IMAP_ARCHIVE_FOLDER`, or deleted, per `PROCESSED_ACTION`
   (`keep` / `move` / `delete`; default `keep`). Messages with nothing
   epaphras reads, or with a report or bounce that can't be read, are never
   moved or deleted — they stay unread and the next digest mentions them —
   unless `INBOX_CLEANUP=1` (for a no-reply, report-only mailbox), which
   deletes messages that contain nothing epaphras reads. Unreadable reports
   are kept either way, and the digest lists what was deleted.
5. A digest of everything not yet sent, from every mailbox, goes out after
   each check that found reports or bounces, or once a day at `DIGEST_TIME`. If sending fails, it's retried on
   the next check; nothing is lost.

## Quick start (Docker)

```sh
cp example.env .env      # fill in mailbox, IMAP host and recipient
make preview             # read-only: writes data/preview/digest.html, sends nothing
make up                  # start the service
make logs
```

All settings are environment variables, documented in
[example.env](example.env).

Without Docker:

```sh
pip install .            # or just run from the checkout
epaphras --env .env        # runs forever; DATA_DIR defaults to /data, set it e.g. DATA_DIR=./data
```

## Commands

| | |
|---|---|
| `epaphras` | run forever |
| `epaphras --once` | one check, then send the digest if one is due |
| `epaphras --once --now` | one check and send the digest now, ignoring `DIGEST_TIME` |
| `epaphras --dry-run` | read the mailbox read-only and write the digest to `DATA_DIR/preview/` — marks nothing, sends nothing, uses no saved state |
| `epaphras --resend` | rebuild the last digest from stored reports with the current layout and send it again (`--dry-run` to only preview); changes no state |
| `epaphras --file a.xml.gz b.zip c.eml` | build a digest from local files and send it (`--dry-run` to only preview) |

`make test` runs the unit tests (`python3 tests/make_fixtures.py` regenerates the fixtures); `make mailpit-test` delivers a digest built
from the test fixtures to a local Mailpit on `localhost:1025`.

## Setting up the reporting address

Point your DMARC record's `rua` at the mailbox:

```
_dmarc.example.org.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.org"
```

If the mailbox is on a **different domain** from the one being reported on,
that domain must authorise it (RFC 7489 §7.1), e.g. for reports about
`other.com` sent to `dmarc@example.org`:

```
other.com._report._dmarc.example.org.  TXT  "v=DMARC1"
```

## Watching more than one mailbox

`EMAIL`/`PASSWORD` is the main mailbox (and, by default, the digest's
sender). Add more with `MAILBOXES`, a comma-separated list of names, each
with its own login:

```
MAILBOXES=SHOP,NEWS
SHOP_EMAIL=no-reply@shop.example
SHOP_PASSWORD=…
NEWS_EMAIL=bounces@news.example
NEWS_PASSWORD=…
NEWS_IMAP_HOST=imap.other-provider.example   # optional; defaults to IMAP_HOST
```

Each mailbox can also set `NAME_IMAP_PORT`, `NAME_IMAP_SECURITY`,
`NAME_IMAP_USER`, `NAME_IMAP_FOLDER`, `NAME_PROCESSED_ACTION`,
`NAME_IMAP_ARCHIVE_FOLDER`, `NAME_INBOX_CLEANUP` and `NAME_BOUNCES`; anything
left out falls back to the main mailbox's setting (the folder to `INBOX`).
Everything goes into one digest to `FWD_REPORT_EMAIL`. If a mailbox can't be
reached, the others are still read and it's retried next time. For separate
digests to separate people, run a second instance with its own `.env` and
data volume instead (`make up ENV=.env.shop PROJECT=epaphras-shop`).

## Setting up a bounce mailbox

Bounces go to the envelope sender (Return-Path) of the email that failed —
usually the From address, unless your sending software sets a separate one.
Make that address a real mailbox and list it in `MAILBOXES` (or make it the
main one). If people also write to that address, leave `INBOX_CLEANUP=0`:
their messages stay unread for you, and the digest mentions them.

## Security notes

- The mailbox password lives in `.env` (never committed; see `.gitignore`).
- XML with a DTD/entities is refused; decompressed size and zip member counts
  are capped.
- The digest carries `Auto-Submitted: auto-generated` so auto-responders don't
  reply to it.

## State

`DATA_DIR/dmarc.sqlite` holds handled message UIDs (per mailbox), the stored
reports (raw and XML), the bounces (recipient, reason and the original's
subject; not the bounce messages themselves), and the digests sent. Deleting it makes the service treat everything in
the folder as new.

## License

MIT — see [LICENSE](LICENSE). Test fixtures (DMARC reports and bounces) are synthetic (`tests/make_fixtures.py`), using only reserved example domains and documentation IP ranges.

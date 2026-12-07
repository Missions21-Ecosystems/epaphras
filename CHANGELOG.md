# Changelog

## 1.1.0 — 2026-12-07

- **Bounces.** With `BOUNCES=1` (default on) epaphras also reads bounces:
  standard delivery status notifications (RFC 3464) and plain-text ones
  (Exim and similar). Each failed recipient is filed under the domain that
  sent the original email, whatever it is, and sorted into problems with how
  we send (authentication, blocklists, spam, throttling: ACTION, grouped by
  receiver), addresses to remove (REVIEW, with how often each has bounced
  before), and full mailboxes / delays (FYI). The "In short" section covers
  them in plain language and `bounces.csv` lists every one. Out-of-office
  replies and delivery confirmations are set aside and counted in the notes.
  A bounced digest is read as a bounce, never as reports.
  **Upgrading:** bounces in your report mailbox used to be left unread (or
  deleted with `INBOX_CLEANUP=1`); now they're reported and then handled per
  `PROCESSED_ACTION`. Set `BOUNCES=0` for the old behaviour.
- **More than one mailbox.** `MAILBOXES=NAME,...` adds mailboxes, each with
  `NAME_EMAIL`/`NAME_PASSWORD` and optional per-mailbox IMAP and handling
  settings (falling back to the main mailbox's). Everything goes into one
  digest; a mailbox that can't be reached doesn't stop the others. The main
  mailbox's saved state is unchanged.
- `make … ENV=.env.x PROJECT=name` runs a second, separate instance (its own
  settings and state volume), for digests to different people.
- Digest titles: "Bounce report digest" with only bounces, "Email report
  digest" with both; bounce-only subjects start `[Bounces]`.

## 1.0.0 — 2026-11-22

- Renamed from `dmarcd` to **Epaphras**: Python package and command
  `epaphras`, Docker image `epaphras:local`, Compose project `epaphras`
  (state volume `epaphras_data`). Existing installs: copy the old
  `dmarcd_dmarcd_data` volume into `epaphras_epaphras_data` before starting,
  or every message in the mailbox is treated as new.
- First public release.

## 0.5.0 — 2026-11-22

- `--resend` rebuilds the most recent digest from the stored reports with the
  current layout and sends it again, without changing any state (add
  `--dry-run` to only preview). Useful after upgrading.

## 0.4.0 — 2026-11-22

- `INBOX_CLEANUP=1` treats the mailbox as a no-reply, report-only inbox:
  messages containing no DMARC report (bounces, auto-replies, spam, people
  writing in) are permanently deleted. Messages with an unreadable report are
  still kept. Each poll adds one note to the next digest listing what was
  deleted. Default off.

## 0.3.0 — 2026-11-22

- Digest opens with an "In short" section for non-technical readers: a
  plain-language status, a few jargon-free sentences (is our email checking
  out, is anyone impersonating us, is any of our own mail failing, how strong
  is protection) and who needs to act. Built from the same analysis as the
  technical findings (`epaphras/plain.py`), so the two always agree.

## 0.2.0 — 2026-11-22

- `PROCESSED_ACTION=keep|move|delete` decides what happens to a report email
  once its reports are saved (default `keep`; setting only
  `IMAP_ARCHIVE_FOLDER` still means `move`). Deletion expunges just that
  message (UID EXPUNGE).
- Messages without a DMARC report, or whose report can't be read, are no
  longer marked read or moved: they stay unread in place and the next digest
  lists them.
- Fix: IMAP capabilities are re-read after login. Servers that announce
  MOVE/UIDPLUS only to logged-in clients (e.g. Dovecot) were treated as
  lacking them, which made moves fall back to COPY + folder-wide EXPUNGE.
- README notes that no AI is involved in reading reports or writing digests.

## 0.1.0 — 2026-11-22

- First release: IMAP polling, report extraction (.xml.gz/.zip/.xml,
  attachments, single-part bodies, forwards), DMARC 1.0/2.0 parsing,
  per-source analysis with ranked findings, HTML + text digest with CSV and
  original attachments, Docker Compose deployment, MIT license.

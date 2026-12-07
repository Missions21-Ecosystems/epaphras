"""epaphras: poll a mailbox for DMARC reports and bounces, email a readable digest.

    python -m epaphras                 run forever (poll every POLL_INTERVAL_SECONDS)
    python -m epaphras --once          one poll, then send the digest if one is due
    python -m epaphras --once --now    ...and send it now even if DIGEST_TIME isn't reached
    python -m epaphras --dry-run       read the mailbox read-only, write the digest to
                                     DATA_DIR/preview/ instead of sending; changes nothing
    python -m epaphras --resend        rebuild the last digest from stored reports and send it
                                     again (e.g. after an upgrade); changes no state
    python -m epaphras --file a.xml.gz b.zip       digest from local files (no mailbox) and
                                     send it; add --dry-run to only preview it
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import time
from datetime import datetime, timedelta
from email.header import decode_header, make_header
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import analyze, bounce, delivery, extract, mail, render
from .config import Config, load_dotenv
from .parse import ReportError, parse_report
from .store import Store

log = logging.getLogger("epaphras")
_stop = False


def _header(msg, name: str) -> str:
    raw = msg.get(name, "")
    try:
        return str(make_header(decode_header(raw))).replace("\n", " ").replace("\r", "")
    except (UnicodeError, LookupError, ValueError):
        return str(raw)


# Outcomes for automatic mail that was read and needs nothing more.
SET_ASIDE = ("autoreply", "dsn-success")


def fully_handled(outcome: str) -> bool:
    """True when everything in the message was read and stored (reports, or
    a bounce), or it was an automatic reply, so the message itself is no
    longer needed."""
    if outcome.startswith("bounces=") or outcome in SET_ASIDE:
        return True
    return outcome.startswith("reports=") and " bad=0 " in f" {outcome} "


def ingest(store: Store, raw: bytes, label: str = "", bounces: bool = True) -> str:
    """Store whatever a message holds: DMARC reports, or (with bounces on) the
    failed recipients of a bounce. Returns a short outcome."""
    msg = extract.parse_message(raw)
    subject = _header(msg, "Subject") or label
    is_dsn = msg.get_content_type() == "multipart/report" and \
        (msg.get_param("report-type") or "").lower() == "delivery-status"
    if not (bounces and is_dsn):
        payloads, forensic = extract.extract(msg)
        if payloads or forensic or not bounces:
            return store_payloads(store, payloads, forensic, subject)
    return store_bounce(store, msg, subject)


def store_bounce(store: Store, msg, subject: str) -> str:
    found = bounce.classify_message(msg)
    if found.kind == "bounce" and found.bounces:
        for b in found.bounces:
            store.add_bounce(b, bounce.receiver(b.recipient_domain, b.remote_mta))
        return f"bounces={len(found.bounces)}"
    if found.kind == "bounce":
        store.add_note(f"Could not read the bounce “{subject}” from {_header(msg, 'From')}: no failed recipient found.")
        return "bounce-unreadable"
    if found.kind == "autoreply":
        return "autoreply"
    if found.kind == "success":
        return "dsn-success"
    return "no-report"


def cfg_bounces() -> bool:
    return os.environ.get("BOUNCES", "1").strip().lower() not in ("0", "false", "no", "off")


def ingest_file(store: Store, path: str) -> str:
    """A saved .eml, or a bare report file (.xml/.xml.gz/.zip)."""
    with open(path, "rb") as fh:
        data = fh.read()
    name = os.path.basename(path)
    if path.lower().endswith(".eml"):
        return ingest(store, data, name, cfg_bounces())
    try:
        found = extract.decode_payload(data, name)
    except Exception as exc:  # noqa: BLE001 - report any unreadable file
        return store_payloads(store, [extract.Payload(name, data, None, str(exc))], [], name)
    payloads = [extract.Payload(n or name, data, x) for n, x in found] or [extract.Payload(name, data, None, "not a gzip/zip/XML file")]
    return store_payloads(store, payloads, [], name)


def store_payloads(store: Store, payloads, forensic, subject: str) -> str:
    added = dup = bad = 0
    for p in payloads:
        if p.xml is None:
            bad += 1
            store.add_note(f"Could not read attachment {p.filename!r} in “{subject}”: {p.error}")
            continue
        try:
            rep = parse_report(p.xml)
        except ReportError as exc:
            bad += 1
            store.add_note(f"Could not parse {p.filename!r} in “{subject}”: {exc}")
            continue
        if store.add_report(rep.org_name, rep.report_id, rep.policy.domain, rep.begin, rep.end, p.filename, p.raw, p.xml):
            added += 1
        else:
            dup += 1
            store.add_note(f"Skipped duplicate report {rep.report_id} from {rep.org_name} ({p.filename}).")
    for f in forensic:
        store.add_forensic(subject, f.fields, f.original_headers)
    if not payloads and not forensic:
        return "no-report"
    return f"reports={added} dup={dup} bad={bad} forensic={len(forensic)}"


def _nothing(cfg: Config) -> str:
    return "no DMARC report or bounce in it" if cfg.bounces else "no DMARC report in it"


def poll(cfg: Config, store: Store, readonly: bool = False) -> int:
    box = mail.Mailbox(cfg, readonly=readonly)
    try:
        if cfg.processed_action == "move":
            box.ensure_folder(cfg.archive_folder)
        seen = store.seen(cfg.state_key, box.uidvalidity)
        new = [u for u in box.uids() if u not in seen]
        if new:
            log.info("%d new message(s) in %s", len(new), cfg.where)
        cleaned: list[str] = []
        set_aside = 0
        for uid, raw in box.fetch(new):
            msg = extract.parse_message(raw)
            outcome = ingest(store, raw, f"uid {uid}", cfg.bounces)
            store.mark_message(cfg.state_key, box.uidvalidity, uid, msg.get("Message-ID", ""),
                               _header(msg, "From"), _header(msg, "Subject"), outcome)
            store.commit()  # per message, so a crash never re-processes or loses one
            log.info("%suid %s from %s: %s", f"{cfg.name}: " if cfg.name else "", uid, _header(msg, "From"), outcome)
            if fully_handled(outcome):
                box.done(uid)
                set_aside += outcome in SET_ASIDE
            elif outcome == "no-report" and cfg.inbox_cleanup:
                box.delete(uid)
                cleaned.append(f"“{_header(msg, 'Subject') or '(no subject)'}” from {_header(msg, 'From') or '?'}")
                log.info("uid %s deleted (INBOX_CLEANUP: %s)", uid, _nothing(cfg))
            else:
                # Not ours to tidy away: a human message, or a report we
                # couldn't read. Leave it unread where it is.
                if outcome == "no-report":
                    store.add_note(f"Left in {cfg.where} ({_nothing(cfg)}): "
                                   f"“{_header(msg, 'Subject')}” from {_header(msg, 'From')}.")
                    store.commit()
                log.info("uid %s left in place, unread", uid)
        if cleaned:
            shown = "; ".join(cleaned[:10]) + (f"; and {len(cleaned) - 10} more" if len(cleaned) > 10 else "")
            store.add_note(f"INBOX_CLEANUP deleted {len(cleaned)} message(s) from {cfg.where} with "
                           f"{_nothing(cfg)}: {shown}.")
            store.commit()
        if set_aside:
            store.add_note(f"Set aside {set_aside} automatic repl{'y' if set_aside == 1 else 'ies'} in {cfg.where} "
                           "(out-of-office messages, delivery confirmations).")
            store.commit()
        return len(new)
    finally:
        box.close()


def _tz(cfg: Config):
    try:
        return ZoneInfo(cfg.tz)
    except (ZoneInfoNotFoundError, ValueError):
        log.warning("unknown TZ %r, using UTC", cfg.tz)
        return ZoneInfo("UTC")


def digest_due(cfg: Config, store: Store, now: datetime | None = None) -> bool:
    if not cfg.digest_time:
        return True
    tz = _tz(cfg)
    now = now or datetime.now(tz)
    hh, mm = (int(x) for x in cfg.digest_time.split(":"))
    slot = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if now < slot:
        slot -= timedelta(days=1)
    return store.last_digest_at() < slot.timestamp()


def build_digest(cfg: Config, store: Store, items=None):
    """(EmailMessage, ids, text, html) for everything not yet sent (or for
    the given (reports, forensic, notes) rows), or None."""
    reports_rows, forensic_rows, note_rows, bounce_rows = items if items is not None else store.pending()
    if not reports_rows and not forensic_rows and not bounce_rows:
        return None  # notes alone (e.g. only duplicates) aren't worth an email
    reports = []
    notes = [n["text"] for n in note_rows]
    for row in reports_rows:
        try:
            reports.append(parse_report(row["xml"]))
        except ReportError as exc:  # stored, so it parsed once; be defensive anyway
            notes.append(f"Report {row['report_id']} could not be re-read: {exc}")
    ips = {rec.source_ip for r in reports for rec in r.records}
    rdns = analyze.reverse_dns(ips) if cfg.rdns else {}
    summaries = analyze.summarize(reports, rdns)
    extra = [analyze.forensic_finding(json.loads(f["fields"])) for f in forensic_rows]
    deliveries = []
    if bounce_rows:
        first = min(r["id"] for r in bounce_rows)
        history = store.bounce_history(sorted({r["recipient"] for r in bounce_rows}), first)
        deliveries = delivery.summarize(delivery.rows_from(bounce_rows, history))
    tz = _tz(cfg)
    subject = render.subject(summaries, extra, deliveries)
    text = render.text_body(summaries, extra, notes, tz, deliveries)
    html = render.html_body(summaries, extra, notes, tz, deliveries)
    attachments = []
    if cfg.attach_csv and reports:
        attachments.append(("dmarc-records.csv", render.records_csv(summaries, rdns), "text/csv"))
    if cfg.attach_csv and deliveries:
        attachments.append(("bounces.csv", render.bounces_csv(deliveries), "text/csv"))
    if cfg.attach_originals:
        used = set()
        for row in reports_rows:
            name = row["filename"] or f"report-{row['id']}"
            if name in used:
                name = f"{row['id']}-{name}"
            used.add(name)
            data = row["raw"] or row["xml"]
            ctype = ("application/gzip" if data[:2] == b"\x1f\x8b" else
                     "application/zip" if data[:4] == b"PK\x03\x04" else "application/xml")
            attachments.append((name, data, ctype))
    msg = mail.build_message(cfg, subject, text, html, attachments)
    ids = ([r["id"] for r in reports_rows], [f["id"] for f in forensic_rows], [n["id"] for n in note_rows],
           [b["id"] for b in bounce_rows])
    return msg, ids, text, html


def send_digest(cfg: Config, store: Store, dry_run: bool = False) -> bool:
    built = build_digest(cfg, store)
    if not built:
        return False
    msg, ids, text, html = built
    if dry_run:
        out = os.path.join(cfg.data_dir, "preview")
        os.makedirs(out, exist_ok=True)
        for name, body in (("digest.txt", text), ("digest.html", html)):
            with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
                fh.write(body)
        with open(os.path.join(out, "digest.eml"), "wb") as fh:
            fh.write(msg.as_bytes())
        log.info("dry run: wrote %s/digest.{txt,html,eml} — subject: %s", out, msg["Subject"])
        return True
    mail.send(cfg, msg)
    store.record_digest(msg["Subject"], cfg.forward_to, *ids)
    log.info("sent digest to %s: %s", ", ".join(cfg.forward_to), msg["Subject"])
    return True


def poll_all(cfg: Config, store: Store, readonly: bool = False) -> None:
    """Poll every mailbox; one failing (network, login) doesn't stop the others."""
    for mb in cfg.mailboxes:
        try:
            poll(mb, store, readonly=readonly)
        except Exception:  # network, auth, server hiccups: log and retry next cycle
            log.exception("poll of %s failed", mb.where if mb.name else mb.email)


def cycle(cfg: Config, store: Store, force_send: bool = False) -> None:
    poll_all(cfg, store)
    try:
        if force_send or digest_due(cfg, store):
            send_digest(cfg, store)
    except Exception:
        log.exception("sending digest failed; will retry next cycle")


def _on_signal(signum, _frame):
    global _stop
    _stop = True
    log.info("signal %s: stopping after this step", signum)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="epaphras", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env", default=".env", help="env file to load when not under Compose (default .env)")
    ap.add_argument("--once", action="store_true", help="run one cycle and exit")
    ap.add_argument("--now", action="store_true", help="with --once: send the digest regardless of DIGEST_TIME")
    ap.add_argument("--dry-run", action="store_true", help="read-only; write the digest to DATA_DIR/preview/")
    ap.add_argument("--resend", action="store_true",
                    help="rebuild the most recent digest from stored reports (current layout) and send it again; "
                         "changes no state (combine with --dry-run to only preview)")
    ap.add_argument("--file", nargs="*", default=[], help="build a digest from local report files instead of the mailbox")
    args = ap.parse_args(argv)

    load_dotenv(args.env)
    if args.file and args.dry_run:
        os.environ.setdefault("EMAIL", "dry-run@example.invalid")
        os.environ.setdefault("PASSWORD", "-")
        os.environ.setdefault("FWD_REPORT_EMAIL", "dry-run@example.invalid")
        os.environ.setdefault("IMAP_HOST", "-")
    cfg = Config.from_env()
    logging.basicConfig(level=getattr(logging, cfg.log_level, logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stdout)
    os.makedirs(cfg.data_dir, exist_ok=True)

    if (args.dry_run and not args.resend) or args.file:
        store = Store(":memory:")  # never touches real state
        for path in args.file:
            log.info("%s: %s", path, ingest_file(store, path))
        if not args.file:
            poll_all(cfg, store, readonly=True)
        store.commit()
        if not send_digest(cfg, store, dry_run=args.dry_run):
            log.info("nothing to report")
        return 0

    store = Store(cfg.db_path)
    if args.resend:
        built = build_digest(cfg, store, store.last_digest_items())
        if not built:
            log.info("no digest has been sent yet; nothing to resend")
            return 1
        msg, _ids, text, html = built
        if args.dry_run:
            out = os.path.join(cfg.data_dir, "preview")
            os.makedirs(out, exist_ok=True)
            for name, body in (("digest.txt", text), ("digest.html", html)):
                with open(os.path.join(out, name), "w", encoding="utf-8") as fh:
                    fh.write(body)
            log.info("resend dry run: wrote %s/digest.{txt,html} — %s", out, msg["Subject"])
        else:
            mail.send(cfg, msg)
            log.info("resent last digest to %s: %s", ", ".join(cfg.forward_to), msg["Subject"])
        return 0
    if args.once:
        cycle(cfg, store, force_send=args.now)
        return 0

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    for mb in cfg.mailboxes:
        log.info("watching %s@%s/%s (processed mail: %s; bounces %s)", mb.imap_user, mb.imap_host, mb.imap_folder,
                 {"keep": "kept", "move": f"moved to {mb.archive_folder}", "delete": "deleted"}[mb.processed_action],
                 "on" if mb.bounces else "off")
    log.info("polling every %ss; digests to %s%s", cfg.poll_interval, ", ".join(cfg.forward_to),
             f" daily at {cfg.digest_time} {cfg.tz}" if cfg.digest_time else "")
    while not _stop:
        cycle(cfg, store)
        deadline = time.monotonic() + cfg.poll_interval
        while not _stop and time.monotonic() < deadline:
            time.sleep(min(5, deadline - time.monotonic()))
    return 0


if __name__ == "__main__":
    sys.exit(main())

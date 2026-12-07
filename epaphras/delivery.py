"""Turn stored bounces into per-domain summaries, findings and plain-language
points for the digest.

Bounces are grouped by the domain the original mail was sent from, whatever
it is, so one mailbox can report for any number of domains. Within a domain
they split into two kinds of problem:

- about us (the receiver refused the mail because of how or what we send:
  authentication, a blocklist, spam, volume). These affect everyone at that
  receiver and need fixing;
- about one address (it doesn't exist, its domain doesn't exist, it's
  disabled). These need removing from our lists.

Full mailboxes and other temporary failures are noted, nothing more.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import bounce as b
from .analyze import ACTION, INFO, REVIEW, SEVERITY_ORDER, Finding

MAX_LISTED = 15  # addresses named in one finding; the CSV has them all


@dataclass
class Row:
    id: int
    received_at: int
    sender_domain: str
    sender: str
    recipient: str
    action: str
    status: str
    category: str
    diagnostic: str
    receiver: str
    remote_mta: str
    original_subject: str
    original_date: str
    earlier: int = 0  # times this address had bounced before (permanent failures)
    first_seen: int = 0

    @property
    def permanent(self) -> bool:
        return self.action == "failed" and not self.status.startswith("4")


@dataclass
class DeliverySummary:
    domain: str
    rows: list[Row]
    findings: list[Finding] = field(default_factory=list)

    @property
    def failed(self) -> list[Row]:
        return [r for r in self.rows if r.permanent]

    @property
    def delayed(self) -> list[Row]:
        return [r for r in self.rows if not r.permanent]

    @property
    def addresses(self) -> int:
        return len({r.recipient for r in self.rows})

    def of(self, *categories: str, permanent: bool | None = None) -> list[Row]:
        return [r for r in self.rows if r.category in categories and (permanent is None or r.permanent == permanent)]


def rows_from(db_rows, history: dict[str, tuple[int, int]] | None = None) -> list[Row]:
    history = history or {}
    out = []
    for r in db_rows:
        earlier, first = history.get(r["recipient"], (0, 0))
        out.append(Row(r["id"], r["received_at"], r["sender_domain"], r["sender"] or "", r["recipient"], r["action"],
                       r["status"] or "", r["category"], r["diagnostic"] or "", r["receiver"] or "",
                       r["remote_mta"] or "", r["original_subject"] or "", r["original_date"] or "", earlier, first))
    return out


def _day(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%b %d") if ts else "?"


def _n(count: int, one: str, many: str | None = None) -> str:
    return f"{count:,} {one if count == 1 else (many or one + 's')}"


def _were(count: int) -> str:
    return "was" if count == 1 else "were"


def _list(items) -> str:
    items = list(dict.fromkeys(items))
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _example(rows: list[Row]) -> str:
    for r in rows:
        if r.diagnostic:
            text = r.diagnostic if len(r.diagnostic) <= 300 else r.diagnostic[:297] + "…"
            return f" Example ({r.receiver}): “{text}”"
    return ""


def _by_receiver(rows: list[Row]) -> dict[str, list[Row]]:
    out: dict[str, list[Row]] = defaultdict(list)
    for r in rows:
        out[r.receiver or "unknown"].append(r)
    return dict(sorted(out.items(), key=lambda kv: -len(kv[1])))


def _findings(s: DeliverySummary) -> list[Finding]:
    d = s.domain
    out: list[Finding] = []

    for receiver, rows in _by_receiver(s.of(b.AUTH)).items():
        out.append(Finding(
            ACTION, d, f"{receiver} refused mail from {d}: it couldn't verify the sender",
            f"{_n(len(rows), 'message')} to {_n(len({r.recipient for r in rows}), 'address', 'addresses')} at {receiver} "
            f"{_were(len(rows))} refused because the receiver couldn't confirm the mail really came from {d} (SPF, DKIM, DMARC or "
            f"reverse DNS)." + _example(rows),
            [f"Check that every service sending as {d} signs with DKIM for {d} and is included in its SPF record; "
             f"the DMARC digest for {d} shows which source fails.",
             f"Make sure {d} publishes a DMARC record (_dmarc.{d}); Gmail and Yahoo require one from bulk senders.",
             "After fixing it, watch the next digests: these refusals should stop within a day or two."],
        ))

    for receiver, rows in _by_receiver(s.of(b.BLOCKLIST)).items():
        lists = _list(sorted({b.blocklist_name(r.diagnostic) for r in rows} - {""})) or "a blocklist"
        ips = sorted({b.sending_ip(r.diagnostic) for r in rows} - {""})
        out.append(Finding(
            ACTION, d, f"Mail from {d} refused by {receiver}: sending server on {lists}",
            f"{_n(len(rows), 'message')} {_were(len(rows))} refused because the sending server" +
            (f" ({', '.join(ips[:3])})" if ips else "") + f" is listed on {lists}." + _example(rows),
            ["Look the server's IP up on the blocklist's own site (for Spamhaus: check.spamhaus.org) to see why.",
             "If the server belongs to your mail provider (a shared server), send them this report: they request "
             "the delisting.",
             "Find the cause: a compromised account sending spam, or mailing old lists full of dead addresses (see "
             "the addresses below)."],
        ))

    for receiver, rows in _by_receiver(s.of(b.SPAM)).items():
        permanent = [r for r in rows if r.permanent]
        out.append(Finding(
            ACTION if permanent else REVIEW, d, f"{receiver} refused mail from {d} as spam or by policy",
            f"{_n(len(rows), 'message')} to {receiver} {_were(len(rows))} refused as spam or by the receiver's policy"
            + ("" if permanent else " (temporarily — they're being retried)") + "." + _example(rows),
            ["Look at what was sent (subjects below and in the CSV): link shorteners, attachments, many links or "
             "spammy wording are common triggers.",
             "Make sure people asked for this mail and can unsubscribe; remove addresses that bounce.",
             "For Gmail, Google Postmaster Tools shows your domain's reputation; Microsoft has SNDS."],
        ))

    for receiver, rows in _by_receiver(s.of(b.RATE)).items():
        out.append(Finding(
            REVIEW, d, f"{receiver} is throttling mail from {d}",
            f"{_n(len(rows), 'message')} to {receiver} {_were(len(rows))} refused or delayed because too much mail arrived too "
            "quickly." + _example(rows),
            ["Send large mailings in smaller batches spread over time.",
             "Remove addresses that bounce: a high bounce rate makes receivers slow you down sooner."],
        ))

    dead = s.of(*b.ADDRESS_PROBLEMS, permanent=True)
    if dead:
        addrs: dict[str, Row] = {}
        for r in dead:
            addrs.setdefault(r.recipient, r)
        shown = []
        for addr, r in list(addrs.items())[:MAX_LISTED]:
            extra = f", bounced {r.earlier} time{'s' if r.earlier != 1 else ''} before (since {_day(r.first_seen)})" \
                if r.earlier else ""
            shown.append(f"{addr} ({b.LABELS[r.category].lower()}{extra})")
        more = f"; and {len(addrs) - MAX_LISTED} more (see the CSV)" if len(addrs) > MAX_LISTED else ""
        repeat = sum(1 for r in addrs.values() if r.earlier)
        out.append(Finding(
            REVIEW, d, f"{_n(len(addrs), 'address', 'addresses')} can't receive mail from {d} — remove them",
            "These addresses don't exist, their domain doesn't take mail, or the mailbox is disabled: "
            + "; ".join(shown) + more + "."
            + (f" {repeat} of them had already bounced before." if repeat else ""),
            [f"Remove or correct these addresses wherever mail is sent from {d} (all of them are in the attached CSV).",
             "Mailing addresses that don't exist hurts your reputation with Gmail, Microsoft and others, and can "
             "get the sending server blocklisted."],
        ))

    large = s.of(b.TOO_LARGE)
    if large:
        out.append(Finding(REVIEW, d, f"{_n(len(large), 'message')} from {d} too large to deliver",
                           "The receivers refused them for their size." + _example(large),
                           ["Send large files as a link instead of an attachment."]))

    other = s.of(b.OTHER)
    if other:
        out.append(Finding(REVIEW, d, f"{_n(len(other), 'message')} from {d} refused for other reasons",
                           "These didn't match a known cause." + _example(other),
                           ["Read the receiver's message in the table below or the CSV; it usually says what to do."]))

    soft = s.of(b.MAILBOX_FULL, b.TEMPORARY) + [r for r in s.rows if not r.permanent and r.category in b.ADDRESS_PROBLEMS]
    if soft:
        full = [r for r in soft if r.category == b.MAILBOX_FULL]
        stuck = sorted({r.recipient for r in full if r.earlier})
        out.append(Finding(
            INFO, d, f"Full mailboxes and delays: {_n(len(soft), 'message')} from {d}",
            (f"{_n(len(full), 'mailbox', 'mailboxes')} full. " if full else "") +
            "Receivers usually keep trying for a few days; a bounce follows only if they give up."
            + (f" Full again after earlier bounces: {', '.join(stuck[:MAX_LISTED])} — probably abandoned." if stuck else ""),
            ["Nothing to do unless the same addresses keep coming back; then remove them."],
        ))

    out.sort(key=lambda f: SEVERITY_ORDER[f.severity])
    return out


def summarize(rows: list[Row]) -> list[DeliverySummary]:
    by_domain: dict[str, list[Row]] = defaultdict(list)
    for r in rows:
        by_domain[r.sender_domain or "unknown"].append(r)
    out = []
    for domain in sorted(by_domain):
        rows = sorted(by_domain[domain], key=lambda r: (not r.permanent, r.category, r.recipient, r.id))
        s = DeliverySummary(domain, rows)
        s.findings = _findings(s)
        out.append(s)
    return out


def plain_points(s: DeliverySummary) -> list[str]:
    """Jargon-free sentences for the "In short" section."""
    d = s.domain
    points = []
    failed, delayed = s.failed, s.delayed
    if failed:
        points.append(f"{_n(len(failed), 'email')} sent from @{d} couldn't be delivered "
                      f"(to {_n(len({r.recipient for r in failed}), 'address', 'addresses')}).")
    if delayed:
        points.append(f"{_n(len(delayed), 'email')} from @{d} {'is' if len(delayed) == 1 else 'are'} delayed: "
                      "the receiving side refused it for now, and it's being retried."
                      if len(delayed) == 1 else
                      f"{_n(len(delayed), 'email')} from @{d} are delayed: the receiving side refused them for now, "
                      "and they're being retried.")

    def at(rows):
        return _list(sorted({r.receiver for r in rows}))

    auth = s.of(b.AUTH)
    if auth:
        points.append(f"{at(auth)} refused {_n(len(auth), 'email')} because it couldn't confirm "
                      f"{'it' if len(auth) == 1 else 'they'} really came from us. A setting is missing, and it "
                      "affects everyone we email there.")
    blocked = s.of(b.BLOCKLIST)
    if blocked:
        points.append(f"{at(blocked)} refused {_n(len(blocked), 'email')} because the server that sends our email "
                      "is on a spam blocklist. Until that's sorted out, more of our email may be refused.")
    spam = s.of(b.SPAM)
    if spam:
        points.append(f"{at(spam)} treated {_n(len(spam), 'email')} as spam and refused "
                      f"{'it' if len(spam) == 1 else 'them'}.")
    rate = s.of(b.RATE)
    if rate:
        points.append(f"{at(rate)} is slowing down our email because a lot arrived at once.")
    dead = {r.recipient for r in s.of(*b.ADDRESS_PROBLEMS, permanent=True)}
    if dead:
        points.append(f"{_n(len(dead), 'address', 'addresses')} we wrote to "
                      f"{'doesn' if len(dead) == 1 else 'don'}'t exist or no longer accept email. "
                      f"{'It' if len(dead) == 1 else 'They'} should be removed from our mailing lists.")
    if not (auth or blocked or spam or rate) and failed:
        points.append("Nothing suggests receivers distrust our email itself.")
    return points


def csv_rows(summaries: list[DeliverySummary]):
    yield ["sender_domain", "recipient", "receiver", "result", "status", "reason", "bounced_before",
           "first_bounced_utc", "diagnostic", "remote_mta", "original_subject", "original_date", "received_utc"]
    for s in summaries:
        for r in s.rows:
            yield [s.domain, r.recipient, r.receiver, "bounced" if r.permanent else "delayed", r.status,
                   b.LABELS.get(r.category, r.category), r.earlier,
                   datetime.fromtimestamp(r.first_seen, timezone.utc).isoformat() if r.first_seen else "",
                   r.diagnostic, r.remote_mta, r.original_subject, r.original_date,
                   datetime.fromtimestamp(r.received_at, timezone.utc).isoformat()]

"""Recognise bounces (non-delivery reports) and automatic replies, and pull
out what failed and why.

A bounce comes back to the envelope sender (Return-Path) of the original
message. Most mail servers send a standard delivery status notification
(RFC 3464: multipart/report; report-type=delivery-status) with one block of
fields per failed recipient. Some (notably Exim with its default settings,
and some older servers) send only plain text, so that is read too, with
simple rules.

Nothing here depends on which domain sent the original mail: every bounce is
filed under the domain of the original message's From address (or, if the
original isn't included, the domain the bounce was sent to), so one mailbox
can collect bounces for any number of domains.
"""

from __future__ import annotations

import email
import re
from dataclasses import dataclass, field
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses, parseaddr

# Categories. "ours" problems are about the sender (authentication, reputation,
# volume, content) and affect everyone at that receiver; "address" problems
# are about one recipient.
NO_MAILBOX = "no_mailbox"  # address doesn't exist
BAD_DOMAIN = "bad_domain"  # domain doesn't exist / doesn't take mail
DISABLED = "disabled"  # mailbox disabled or inactive
MAILBOX_FULL = "mailbox_full"
AUTH = "auth"  # receiver didn't trust the mail (SPF/DKIM/DMARC/PTR)
BLOCKLIST = "blocklist"  # sending server's IP or domain is on a blocklist
SPAM = "spam"  # refused as spam or by content/policy
RATE = "rate"  # too much mail too fast; throttled
TOO_LARGE = "too_large"
TEMPORARY = "temporary"  # other temporary failure
OTHER = "other"  # other permanent failure

ADDRESS_PROBLEMS = (NO_MAILBOX, BAD_DOMAIN, DISABLED)
SENDER_PROBLEMS = (AUTH, BLOCKLIST, SPAM, RATE)

LABELS = {
    NO_MAILBOX: "Address doesn't exist",
    BAD_DOMAIN: "Domain doesn't exist or takes no mail",
    DISABLED: "Mailbox disabled",
    MAILBOX_FULL: "Mailbox full",
    AUTH: "Not trusted (authentication)",
    BLOCKLIST: "Blocklisted",
    SPAM: "Refused as spam / by policy",
    RATE: "Throttled (too much mail)",
    TOO_LARGE: "Message too large",
    TEMPORARY: "Temporary failure",
    OTHER: "Other permanent failure",
}

# Known blocklists, for naming them in the digest.
BLOCKLISTS = [
    ("spamhaus", "Spamhaus"),
    ("barracuda", "Barracuda"),
    ("spamcop", "SpamCop"),
    ("sorbs", "SORBS"),
    ("uceprotect", "UCEPROTECT"),
    ("s3150", "Microsoft's blocklist"),
    ("s3140", "Microsoft's blocklist"),
    ("proofpoint", "Proofpoint"),
    ("cloudmark", "Cloudmark"),
    ("invaluement", "invaluement"),
]

# Big mailbox providers, by recipient domain or receiving server.
RECEIVERS = [
    ("Gmail / Google", ("gmail.com", "googlemail.com", "google.com")),
    ("Microsoft (Outlook, Hotmail, 365)", ("outlook.com", "hotmail.com", "live.com", "msn.com",
                                           "protection.outlook.com", "outlook.office365.com")),
    ("Yahoo / AOL", ("yahoo.com", "ymail.com", "aol.com", "yahoodns.net")),
    ("Apple iCloud", ("icloud.com", "me.com", "mac.com")),
    ("Comcast", ("comcast.net",)),
    ("Proton", ("proton.me", "protonmail.com", "protonmail.ch")),
    ("Zoho", ("zoho.com", "zohomail.com")),
]

_BOUNCE_SENDERS = ("mailer-daemon", "postmaster", "mail-daemon", "mailerdaemon", "mdaemon")
_BOUNCE_SUBJECTS = re.compile(
    r"undeliver|delivery status notification|delivery failure|failure notice|returned mail|"
    r"mail delivery failed|delivery has failed|could not be delivered|non[- ]?delivery|"
    r"delivery (?:report|problem|incomplete)|message not delivered|nicht zustellbar|"
    r"unzustellbar|non remis|no se puede entregar", re.I)
_AUTOREPLY_SUBJECTS = re.compile(
    r"out of (?:the )?office|automatic reply|auto[- ]?reply|autoreply|auto[- ]?response|"
    r"on vacation|away from (?:my|the) (?:desk|office)|abwesenheit|r[ée]ponse automatique|"
    r"respuesta autom[áa]tica", re.I)

_ENHANCED = re.compile(r"\b([245])\.(\d{1,3})\.(\d{1,3})\b")
_BASIC = re.compile(r"\b([45]\d\d)[\s-]")
_EMAIL = re.compile(r"<?([A-Za-z0-9._%+'=-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})>?")
_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


@dataclass
class Bounce:
    recipient: str
    action: str  # failed | delayed
    status: str  # enhanced status code, e.g. 5.1.1 ("" if none given)
    diagnostic: str  # the receiving server's words
    remote_mta: str = ""
    reporting_mta: str = ""
    sender: str = ""  # From address of the original message
    sender_domain: str = ""
    original_subject: str = ""
    original_date: str = ""
    original_message_id: str = ""
    parsed_from: str = "dsn"  # dsn | text
    category: str = field(default="")

    @property
    def recipient_domain(self) -> str:
        return self.recipient.rpartition("@")[2].lower()

    @property
    def permanent(self) -> bool:
        return self.action == "failed" and not self.status.startswith("4")


@dataclass
class Classified:
    kind: str  # bounce | autoreply | success | none
    bounces: list[Bounce] = field(default_factory=list)


def _h(msg: Message, name: str) -> str:
    raw = msg.get(name, "")
    try:
        return " ".join(str(make_header(decode_header(raw))).split())
    except (UnicodeError, LookupError, ValueError):
        return " ".join(str(raw).split())


def _addr(value: str) -> str:
    value = value.strip()
    if ";" in value:  # "rfc822; user@example.org"
        value = value.split(";", 1)[1]
    return parseaddr(value.strip())[1].strip("<> ").lower() or value.strip("<> ").lower()


def _domain(address: str) -> str:
    return address.rpartition("@")[2].lower().strip(".") if "@" in address else ""


def _mta(value: str) -> str:
    return value.split(";", 1)[1].strip() if ";" in value else value.strip()


def _strip_type(value: str) -> str:
    """'smtp; 550 5.1.1 ...' -> '550 5.1.1 ...'"""
    head, sep, rest = value.partition(";")
    if sep and head.strip().lower() in ("smtp", "x-postfix", "x-unix", "x-local", "x-exim", "x-mta"):
        return rest.strip()
    return value.strip()


def receiver(recipient_domain: str, remote_mta: str = "") -> str:
    """A friendly name for whoever runs the receiving mailbox."""
    for name in (recipient_domain, remote_mta.lower()):
        name = name.strip(".").rstrip("]").split()[0] if name.strip() else ""
        for label, suffixes in RECEIVERS:
            if any(name == s or name.endswith("." + s) for s in suffixes):
                return label
    return recipient_domain or "unknown"


def blocklist_name(diagnostic: str) -> str:
    low = diagnostic.lower()
    for key, name in BLOCKLISTS:
        if key in low:
            return name
    return ""


def sending_ip(diagnostic: str) -> str:
    """An IP the receiver quotes in its refusal (usually the sending server)."""
    m = _IP.search(diagnostic)
    return m.group(1) if m else ""


def classify(status: str, diagnostic: str, action: str = "failed") -> str:
    """Category for one failed recipient, from its status code and text."""
    d = " ".join(diagnostic.lower().split())
    code = status or (_ENHANCED.search(d).group(0) if _ENHANCED.search(d) else "")
    temporary = action == "delayed" or code.startswith("4") or (not code and re.search(r"\b4\d\d\b", d[:6]) is not None)

    if code in ("5.7.26", "5.7.27", "5.7.25", "5.7.23", "5.7.24", "5.7.509", "5.7.515", "4.7.26", "4.7.27", "4.7.25",
                "4.7.23", "4.7.24") or re.search(
            r"dmarc|\bspf\b|dkim|unauthenticated|not authenticated|authentication (?:check|required)|"
            r"reverse dns|ptr record|sender policy framework", d):
        return AUTH
    if blocklist_name(d) or re.search(r"block ?list|black ?list|\brbl\b|\bdnsbl\b|listed (?:at|on|in|by)|"
                                      r"poor reputation|ip reputation|bad reputation", d):
        return BLOCKLIST
    if code in ("4.7.28", "4.7.0", "4.2.1", "5.7.28") and re.search(r"rate|too many|unusual|limit", d) or re.search(
            r"rate limit|rate-limit|ratelimit|too many (?:messages|emails|connections|recipients)|"
            r"exceeded .*(?:sending|message) limit|throttl|unusual rate|try again later.*volume", d):
        return RATE
    if code in ("5.1.2", "5.4.4", "5.4.310", "5.4.1") or re.search(
            r"host (?:or domain name )?not found|domain (?:not found|does not exist|has no mx)|"
            r"no mx|name or service not known|nxdomain|unrouteable mail domain|all relevant mx records point", d):
        return BAD_DOMAIN if not temporary else TEMPORARY
    if code in ("5.1.1", "5.1.0", "5.1.10", "5.1.6") or re.search(
            r"user unknown|unknown user|no such (?:user|mailbox|recipient|address)|does not exist|doesn't exist|"
            r"not exist|recipient (?:address )?rejected|invalid (?:recipient|mailbox|address)|"
            r"address (?:not found|rejected|unknown)|mailbox (?:not found|unavailable|does not)|"
            r"unrouteable address|recipient not found|account (?:that you tried to reach )?does not exist|"
            r"resolver\.adr\.recipientnotfound|no mailbox here", d):
        return NO_MAILBOX if not temporary else TEMPORARY
    if code in ("5.2.1",) or re.search(r"disabled|inactive|deactivated|suspended|account (?:is )?locked|"
                                       r"no longer (?:active|in use|available)", d):
        return DISABLED
    if code in ("5.2.2", "4.2.2") or re.search(r"quota|mailbox (?:is )?full|over ?quota|insufficient (?:storage|space)|"
                                              r"exceeded storage|mailbox size limit", d):
        return MAILBOX_FULL
    if code in ("5.3.4", "5.2.3", "5.3.0") and re.search(r"size|large|big", d) or re.search(
            r"message (?:is )?too (?:large|big)|size (?:limit|exceeds)|exceeds (?:the )?(?:maximum )?(?:message )?size", d):
        return TOO_LARGE
    if code.startswith(("5.7", "4.7")) or re.search(
            r"spam|junk|content|policy|rejected for policy|not accepted|blocked|suspicious|phish|malware|virus|"
            r"bulk mail|denied", d):
        return TEMPORARY if temporary and not re.search(r"spam|junk|block|phish", d) else SPAM
    return TEMPORARY if temporary else OTHER


def _original(msg: Message) -> Message | None:
    """The returned copy of the original message (or just its headers)."""
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "message/rfc822":
            payload = part.get_payload()
            if isinstance(payload, list) and payload:
                return payload[0]
        if ctype == "text/rfc822-headers":
            raw = part.get_payload(decode=True) or b""
            return email.message_from_bytes(raw.split(b"\n\n", 1)[0] + b"\n\n")
    return None


def _original_from_text(text: str) -> Message | None:
    """Exim/qmail put the original after a marker line in the text body."""
    m = re.search(r"^-{2,}.*(?:copy of the message|original message|below this line|headers? of the).*$\n",
                  text, re.I | re.M)
    if not m:
        return None
    rest = text[m.end():].lstrip("\n")
    head = rest.split("\n\n", 1)[0]
    if not re.match(r"^[A-Za-z-]+:", head):
        return None
    return email.message_from_string(head + "\n\n")


def _fill_original(bounces: list[Bounce], orig: Message | None, fallback_sender: str) -> None:
    sender = subject = date = mid = ""
    if orig is not None:
        sender = parseaddr(_h(orig, "From"))[1].lower()
        subject, date, mid = _h(orig, "Subject"), _h(orig, "Date"), _h(orig, "Message-ID")
    for b in bounces:
        b.sender = sender or fallback_sender
        b.sender_domain = _domain(b.sender) or "unknown"
        b.original_subject, b.original_date, b.original_message_id = subject, date, mid


def _texts(msg: Message) -> str:
    out = []
    for part in msg.walk():
        if part.get_content_type() == "text/plain" and not part.get_filename():
            raw = part.get_payload(decode=True)
            if raw:
                out.append(raw.decode(part.get_content_charset() or "utf-8", "replace"))
        if part.get_content_type() == "message/rfc822":
            break  # the original message's own text isn't part of the report
    return "\n".join(out).replace("\r\n", "\n")


def _from_dsn(msg: Message) -> list[Bounce] | None:
    for part in msg.walk():
        if part.get_content_type() != "message/delivery-status":
            continue
        blocks = part.get_payload()
        if not isinstance(blocks, list):
            raw = part.get_payload(decode=True) or str(blocks).encode()
            text = raw.decode("utf-8", "replace").replace("\r\n", "\n").strip()
            blocks = [email.message_from_string(b + "\n\n") for b in re.split(r"\n\s*\n", text) if b.strip()]
        if not blocks:
            return []
        per_message = blocks[0]
        reporting = _mta(per_message.get("Reporting-MTA", ""))
        out: list[Bounce] = []
        for blk in blocks[1:] if len(blocks) > 1 else blocks:
            rcpt = blk.get("Final-Recipient") or blk.get("Original-Recipient") or ""
            if not rcpt:
                continue
            action = " ".join(str(blk.get("Action", "failed")).split()).lower()
            if action not in ("failed", "delayed"):
                continue  # delivered / relayed / expanded: a success notice
            status = " ".join(str(blk.get("Status", "")).split())
            status = _ENHANCED.search(status).group(0) if _ENHANCED.search(status) else ""
            diag = _strip_type(" ".join(str(blk.get("Diagnostic-Code", "")).split()))
            b = Bounce(_addr(str(rcpt)), action, status, diag, _mta(blk.get("Remote-MTA", "")), reporting)
            out.append(b)
        return out
    return None


def _from_text(msg: Message, text: str) -> list[Bounce]:
    """Plain-text bounces: each failed address followed by the reason."""
    cut = re.search(r"^-{2,}.*(?:copy of the message|original message|below this line|headers? of the).*$",
                    text, re.I | re.M)
    body = text[:cut.start()] if cut else text
    own = {a.lower() for _, a in getaddresses([_h(msg, "From"), _h(msg, "To"), _h(msg, "Reply-To")]) if a}
    lines = body.split("\n")
    found: list[tuple[str, list[str]]] = []
    for line in lines:
        stripped = line.strip()
        m = _EMAIL.fullmatch(stripped.rstrip(":")) or _EMAIL.match(stripped) if stripped else None
        addr = m.group(1).lower() if m else ""
        starts_with_addr = bool(m) and stripped.lstrip("<").lower().startswith(addr)
        if addr and starts_with_addr and addr not in own and not any(addr == f[0] for f in found):
            found.append((addr, [stripped[m.end():].strip(" :")]))
        elif found and stripped:
            found[-1][1].append(stripped)
    out = []
    for addr, reason in found:
        diag = " ".join(r for r in reason if r)[:600]
        enh = _ENHANCED.search(diag)
        status = enh.group(0) if enh else ""
        temporary = status.startswith("4") or bool(re.search(r"\btemporar|deferred|will (?:keep|continue) trying|"
                                                             r"still trying|retry", diag, re.I)) and not status.startswith("5")
        out.append(Bounce(addr, "delayed" if temporary else "failed", status, diag, parsed_from="text"))
    return out


def _is_bounce_like(msg: Message) -> bool:
    sender = parseaddr(_h(msg, "From"))[1].lower()
    local = sender.partition("@")[0]
    if any(local.startswith(s) for s in _BOUNCE_SENDERS):
        return True
    if msg.get("Return-Path", "").strip() == "<>" and _BOUNCE_SUBJECTS.search(_h(msg, "Subject")):
        return True
    return bool(_BOUNCE_SUBJECTS.search(_h(msg, "Subject"))) and "auto-submitted" in {k.lower() for k in msg.keys()}


def is_autoreply(msg: Message) -> bool:
    """Out-of-office and other automatic replies (RFC 3834 sends them to the
    Return-Path, so a bounce mailbox gets them too)."""
    if _h(msg, "Auto-Submitted").lower().startswith("auto-replied"):
        return True
    if msg.get("X-Autoreply") or msg.get("X-Autorespond"):
        return True
    return bool(_AUTOREPLY_SUBJECTS.search(_h(msg, "Subject")))


def classify_message(msg: Message) -> Classified:
    """What kind of automatic mail this is, with any bounces found in it."""
    to = parseaddr(_h(msg, "X-Original-To") or _h(msg, "Delivered-To") or _h(msg, "To"))[1].lower()
    report_type = (msg.get_param("report-type") or "").lower() if msg.get_content_type() == "multipart/report" else ""
    dsn = _from_dsn(msg)
    if dsn is not None or report_type == "delivery-status":
        bounces = dsn or []
        if not bounces:
            # A DSN with only success notices (or nothing readable in it).
            return Classified("success" if dsn is not None else "bounce", [])
        _fill_original(bounces, _original(msg), to)
        for b in bounces:
            b.category = classify(b.status, b.diagnostic, b.action)
        return Classified("bounce", bounces)
    if _is_bounce_like(msg):
        text = _texts(msg)
        bounces = _from_text(msg, text)
        if bounces:
            _fill_original(bounces, _original(msg) or _original_from_text(text), to)
            for b in bounces:
                b.category = classify(b.status, b.diagnostic, b.action)
            return Classified("bounce", bounces)
    if is_autoreply(msg):
        return Classified("autoreply")
    return Classified("none")

"""Regenerate the test fixtures: synthetic DMARC aggregate reports for
example.org, and synthetic bounces, using only RFC 2606 domains and RFC 5737
documentation IPs.

    python3 tests/make_fixtures.py

The scenarios mirror real-world shapes: a bulk-mail provider that passes on
DKIM only, a mailbox provider that sometimes sends unsigned mail (SPF-only),
and a forwarding filter service.
"""

import gzip
import io
import os
import zipfile

OUT = os.path.join(os.path.dirname(__file__), "fixtures")
DOMAIN = "example.org"
BEGIN, END = 1795219200, 1795305599


def dkim(domain, selector, result="pass"):
    return f"<dkim><domain>{domain}</domain><selector>{selector}</selector><result>{result}</result></dkim>"


def spf(domain, result="pass"):
    return f"<spf><domain>{domain}</domain><result>{result}</result></spf>"


def record(ip, count, dkim_eval, spf_eval, auth, envelope_to=""):
    to = f"<envelope_to>{envelope_to}</envelope_to>" if envelope_to else ""
    return f"""  <record>
    <row>
      <source_ip>{ip}</source_ip>
      <count>{count}</count>
      <policy_evaluated><disposition>none</disposition><dkim>{dkim_eval}</dkim><spf>{spf_eval}</spf></policy_evaluated>
    </row>
    <identifiers>{to}<header_from>{DOMAIN}</header_from></identifiers>
    <auth_results>{"".join(auth)}</auth_results>
  </record>
"""


def report(org, email, report_id, records, policy_extra=""):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feedback>
  <version>1.0</version>
  <report_metadata>
    <org_name>{org}</org_name>
    <email>{email}</email>
    <report_id>{report_id}</report_id>
    <date_range><begin>{BEGIN}</begin><end>{END}</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>{DOMAIN}</domain><adkim>r</adkim><aspf>r</aspf><p>none</p>{policy_extra}<pct>100</pct>
  </policy_published>
{"".join(records)}</feedback>
""".encode()


# Bulk-mail provider (Brevo-style): DKIM signs as example.org, SPF uses the
# provider's own bounce domain, so SPF never aligns.
def esp(ip, n, bounce, extra_sig=False, to=""):
    auth = [dkim(DOMAIN, "brevo1")] + ([dkim("mailin.fr", "brevo1")] if extra_sig else []) + [spf(bounce)]
    return record(ip, n, "pass", "fail", auth, to)


# Mailbox provider: normally DKIM selector "x" + aligned SPF.
def mbox(ip, n=1, signed=True):
    auth = ([dkim(DOMAIN, "x")] if signed else []) + [spf(DOMAIN)]
    return record(ip, n, "pass" if signed else "fail", "pass", auth)


google = report("google.com", "noreply-dmarc-support@google.com", "1234567890123456789", [
    esp("203.0.113.25", 4, "a.d.sender-sib.com"),
    esp("203.0.113.26", 4, "b.d.sender-sib.com"),
    # Forwarded through a filtering service: DKIM survives, SPF is theirs.
    record("192.0.2.140", 1, "pass", "fail",
           [dkim("antispam.mailspamprotection.com", "default"), dkim(DOMAIN, "brevo1"), spf("forwarder.example.net")]),
    esp("203.0.113.104", 11, "c.d.sender-sib.com"),
    esp("203.0.113.104", 69, "c.d.sender-sib.com", extra_sig=True),
    mbox("198.51.100.11", signed=False),
    mbox("198.51.100.68"),
    mbox("198.51.100.83"),
    mbox("198.51.100.110"),
    mbox("198.51.100.146", signed=False),
    mbox("198.51.100.148"),
    mbox("198.51.100.200"),
    mbox("198.51.100.227", signed=False),
], "<sp>none</sp><np>none</np>")

yahoo = report("Yahoo", "dmarchelp@yahooinc.example", "1795219200.100000000000000000000000000000000000001", [
    mbox("198.51.100.200"),
    esp("203.0.113.104", 8, "c.d.sender-sib.com", extra_sig=True),
    esp("203.0.113.25", 1, "a.d.sender-sib.com"),
])

outlook = report("Enterprise Outlook", "dmarcreport@microsoft.example", "0123456789abcdef0123456789abcdef", [
    esp("203.0.113.25", 1, "a.d.sender-sib.com", to="example.com"),
    esp("203.0.113.26", 2, "b.d.sender-sib.com", to="example.net"),
    esp("203.0.113.26", 1, "b.d.sender-sib.com", to="example.edu"),
    esp("203.0.113.26", 1, "b.d.sender-sib.com", to="test.example"),
], "<sp>none</sp><fo>0</fo>")


# --- Bounces -------------------------------------------------------------
# Standard delivery status notifications (RFC 3464) as Postfix and big
# providers send them, a plain-text Exim bounce, a delay warning and an
# out-of-office reply. Two sending domains (example.org and example.com), to
# show bounces are filed under whichever domain sent the original.

DSN_POSTFIX = """Return-Path: <>
From: MAILER-DAEMON@relay.example.net (Mail Delivery System)
To: no-reply@example.org
Subject: Undelivered Mail Returned to Sender
Date: Mon, 30 Nov 2026 10:00:00 +0000
Message-ID: <dsn1@relay.example.net>
Auto-Submitted: auto-replied
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="B1"

--B1
Content-Type: text/plain; charset=us-ascii

I'm sorry to have to inform you that your message could not
be delivered to one or more recipients.

--B1
Content-Type: message/delivery-status

Reporting-MTA: dns; relay.example.net
Arrival-Date: Mon, 30 Nov 2026 09:59:58 +0000

Final-Recipient: rfc822; gone@example.com
Original-Recipient: rfc822;gone@example.com
Action: failed
Status: 5.1.1
Remote-MTA: dns; mx.example.com
Diagnostic-Code: smtp; 550 5.1.1 <gone@example.com>: Recipient address
    rejected: User unknown in virtual mailbox table

Final-Recipient: rfc822; staff@example.net
Action: failed
Status: 5.7.1
Remote-MTA: dns; mx.example.net
Diagnostic-Code: smtp; 554 5.7.1 Service unavailable; Client host [192.0.2.10]
    blocked using zen.spamhaus.org

--B1
Content-Type: text/rfc822-headers

From: Example Org <no-reply@example.org>
To: undisclosed-recipients:;
Subject: A new prayer letter is waiting
Date: Mon, 30 Nov 2026 09:59:50 +0000
Message-ID: <letter1@example.org>

--B1--
"""

DSN_AUTH = """Return-Path: <>
From: Mail Delivery Subsystem <mailer-daemon@mail.example.net>
To: news@example.com
Subject: Delivery Status Notification (Failure)
Date: Tue, 01 Dec 2026 08:00:00 +0000
Message-ID: <dsn2@mail.example.net>
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="B2"

--B2
Content-Type: text/plain; charset=UTF-8

Address not found? No: your message was blocked.

--B2
Content-Type: message/delivery-status

Reporting-MTA: dns; mail.example.net

Final-Recipient: rfc822; reader@example.net
Action: failed
Status: 5.7.26
Remote-MTA: dns; mx1.example.net. (192.0.2.30)
Diagnostic-Code: smtp; 550-5.7.26 This mail has been blocked because the sender
 is unauthenticated. 550-5.7.26 Gmail requires all senders to authenticate
 with either SPF or DKIM.

--B2
Content-Type: message/rfc822

From: Example Com News <news@example.com>
To: reader@example.net
Subject: December news
Date: Tue, 01 Dec 2026 07:59:58 +0000
Message-ID: <news1@example.com>

Hello.

--B2--
"""

EXIM_TEXT = """Return-Path: <>
From: Mail Delivery System <Mailer-Daemon@mx.example.org>
To: no-reply@example.org
Subject: Mail delivery failed: returning message to sender
Date: Wed, 02 Dec 2026 12:00:00 +0000
Message-ID: <exim1@mx.example.org>
Auto-Submitted: auto-replied
Content-Type: text/plain; charset=us-ascii

This message was created automatically by mail delivery software.

A message that you sent could not be delivered to one or more of its
recipients. This is a permanent error. The following address(es) failed:

  nobody@example.net
    host mx.example.net [192.0.2.40]
    SMTP error from remote mail server after RCPT TO:<nobody@example.net>:
    550 5.1.1 The email account that you tried to reach does not exist.
  full@example.edu
    host mx.example.edu [192.0.2.41]
    SMTP error from remote mail server after RCPT TO:<full@example.edu>:
    552 5.2.2 Mailbox full: over quota

------ This is a copy of the message, including all the headers. ------

Return-path: <no-reply@example.org>
From: Example Org <no-reply@example.org>
To: undisclosed-recipients:;
Subject: Your Prayer Partner invitation
Date: Wed, 02 Dec 2026 11:59:58 +0000

Body text.
"""

DSN_DELAYED = """Return-Path: <>
From: MAILER-DAEMON@relay.example.net (Mail Delivery System)
To: no-reply@example.org
Subject: Delayed Mail (still being retried)
Date: Thu, 03 Dec 2026 06:00:00 +0000
Message-ID: <dsn3@relay.example.net>
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="B3"

--B3
Content-Type: text/plain

This is a warning only. The mail system will keep trying.

--B3
Content-Type: message/delivery-status

Reporting-MTA: dns; relay.example.net

Final-Recipient: rfc822; slow@example.edu
Action: delayed
Status: 4.4.1
Diagnostic-Code: X-Postfix; connect to mx.example.edu[192.0.2.50]:25:
    Connection timed out

--B3
Content-Type: text/rfc822-headers

From: no-reply@example.org
Subject: A new prayer letter is waiting

--B3--
"""

AUTOREPLY = """From: Someone <someone@example.net>
To: no-reply@example.org
Subject: Automatic reply: A new prayer letter is waiting
Date: Thu, 03 Dec 2026 07:00:00 +0000
Message-ID: <ooo1@example.net>
Auto-Submitted: auto-replied
Content-Type: text/plain

I'm away until Monday.
"""

BOUNCES = {
    "bounce-postfix.eml": DSN_POSTFIX,
    "bounce-auth.eml": DSN_AUTH,
    "bounce-exim.eml": EXIM_TEXT,
    "bounce-delayed.eml": DSN_DELAYED,
    "autoreply.eml": AUTOREPLY,
}


def main():
    os.makedirs(OUT, exist_ok=True)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo(f"google.com!{DOMAIN}!{BEGIN}!{END}.xml", date_time=(2026, 11, 21, 0, 0, 0))
        zf.writestr(info, google)
    files = {
        "google.zip": buf.getvalue(),
        # mtime=0 keeps the output byte-identical between runs.
        "yahoo.xml.gz": gzip.compress(yahoo, mtime=0),
        "outlook.xml.gz": gzip.compress(outlook, mtime=0),
    }
    files.update({name: text.replace("\n", "\r\n").encode() for name, text in BOUNCES.items()})
    for name, data in files.items():
        with open(os.path.join(OUT, name), "wb") as fh:
            fh.write(data)
        print("wrote", os.path.join(OUT, name))


if __name__ == "__main__":
    main()

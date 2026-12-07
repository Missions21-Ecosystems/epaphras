import gzip
import io
import os
import sys
import unittest
import zipfile
from datetime import datetime
from email.message import EmailMessage
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from epaphras import analyze, bounce, delivery, extract, plain, render  # noqa: E402
from epaphras import mail  # noqa: E402
from epaphras import __main__ as main_mod  # noqa: E402
from epaphras.__main__ import build_digest, digest_due, fully_handled, ingest  # noqa: E402
from epaphras.config import Config  # noqa: E402
from epaphras.parse import ReportError, parse_report  # noqa: E402
from epaphras.store import Store  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def fixture(name: str) -> bytes:
    with open(os.path.join(FIX, name), "rb") as fh:
        return fh.read()


def report_xml(records: str, p: str = "none", ns: str = "", org: str = "example.net", rid: str = "r1") -> bytes:
    xmlns = f' xmlns="{ns}"' if ns else ""
    return f"""<?xml version="1.0"?>
<feedback{xmlns}>
  <report_metadata><org_name>{org}</org_name><email>d@{org}</email><report_id>{rid}</report_id>
    <date_range><begin>1795219200</begin><end>1795305599</end></date_range></report_metadata>
  <policy_published><domain>example.org</domain><adkim>r</adkim><aspf>r</aspf><p>{p}</p><pct>100</pct></policy_published>
  {records}
</feedback>""".encode()


def rec(ip, count, dkim, spf, auth="", reason="", disposition="none", env=""):
    reason_xml = f"<reason><type>{reason}</type></reason>" if reason else ""
    env_xml = f"<envelope_from>{env}</envelope_from>" if env else ""
    return f"""<record><row><source_ip>{ip}</source_ip><count>{count}</count>
      <policy_evaluated><disposition>{disposition}</disposition><dkim>{dkim}</dkim><spf>{spf}</spf>{reason_xml}</policy_evaluated></row>
      <identifiers><header_from>example.org</header_from>{env_xml}</identifiers>
      <auth_results>{auth}</auth_results></record>"""


def cfg(**kw) -> Config:
    base = dict(email="dmarc@example.org", password="x", forward_to=["me@example.org"], imap_host="imap.example.org",
                smtp_host="smtp.example.org", from_addr="dmarc@example.org", data_dir="/nonexistent", rdns=False)
    base.update(kw)
    return Config(**base)


class ExtractTests(unittest.TestCase):
    def test_forwarded_zip_attachment(self):
        msg = MIMEMultipart()
        msg.attach(MIMEText("see attached"))
        msg.attach(MIMEApplication(fixture("google.zip"), "zip", Name="google.com!example.zip"))
        payloads, forensic = extract.extract(extract.parse_message(msg.as_bytes()))
        self.assertEqual(len(payloads), 1)
        self.assertTrue(payloads[0].xml.lstrip().startswith(b"<?xml"))
        self.assertTrue(payloads[0].filename.endswith(".xml"))

    def test_direct_single_part_gzip_without_filename(self):
        # Several reporters send the report as the whole message body.
        msg = EmailMessage()
        msg["Subject"] = "Report Domain: example.org"
        msg.set_content(fixture("yahoo.xml.gz"), maintype="application", subtype="gzip")
        payloads, _ = extract.extract(extract.parse_message(msg.as_bytes()))
        self.assertEqual(len(payloads), 1)
        self.assertIsNotNone(payloads[0].xml)
        self.assertEqual(parse_report(payloads[0].xml).org_name, "Yahoo")

    def test_report_nested_in_forwarded_message(self):
        inner = MIMEMultipart()
        inner.attach(MIMEApplication(fixture("outlook.xml.gz"), "gzip", Name="outlook.xml.gz"))
        outer = MIMEMultipart()
        outer.attach(MIMEText("fwd"))
        part = MIMEApplication(b"", "octet-stream")
        from email.mime.message import MIMEMessage
        outer.attach(MIMEMessage(inner))
        del part
        payloads, _ = extract.extract(extract.parse_message(outer.as_bytes()))
        self.assertEqual(len(payloads), 1)
        self.assertIsNotNone(payloads[0].xml)

    def test_plain_xml_and_octet_stream_zip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("r.xml", report_xml(rec("192.0.2.1", 1, "pass", "pass")))
        msg = MIMEMultipart()
        msg.attach(MIMEApplication(buf.getvalue(), "octet-stream"))  # no filename at all
        msg.attach(MIMEApplication(report_xml(rec("192.0.2.2", 1, "pass", "pass"), rid="r2"), "xml", Name="r2.xml"))
        payloads, _ = extract.extract(extract.parse_message(msg.as_bytes()))
        self.assertEqual(len([p for p in payloads if p.xml]), 2)

    def test_corrupt_gzip_reported_not_raised(self):
        msg = MIMEMultipart()
        msg.attach(MIMEApplication(b"\x1f\x8bnot really gzip", "gzip", Name="bad.xml.gz"))
        payloads, _ = extract.extract(extract.parse_message(msg.as_bytes()))
        self.assertEqual(len(payloads), 1)
        self.assertIsNone(payloads[0].xml)
        self.assertIn("decompress", payloads[0].error)

    def test_decompression_limit(self):
        old = extract.MAX_XML_BYTES
        extract.MAX_XML_BYTES = 1000
        try:
            with self.assertRaises(ValueError):
                extract.decode_payload(gzip.compress(b"<?xml" + b" " * 5000), "big.xml.gz")
        finally:
            extract.MAX_XML_BYTES = old

    def test_forensic_report(self):
        raw = (b"From: reporter@example.net\r\nSubject: Report\r\nMIME-Version: 1.0\r\n"
               b'Content-Type: multipart/report; report-type=feedback-report; boundary="b"\r\n\r\n'
               b"--b\r\nContent-Type: text/plain\r\n\r\nThis is an authentication failure report\r\n"
               b"--b\r\nContent-Type: message/feedback-report\r\n\r\n"
               b"Feedback-Type: auth-failure\r\nAuth-Failure: dmarc\r\nSource-IP: 203.0.113.9\r\n"
               b"Reported-Domain: example.org\r\n\r\n"
               b"--b\r\nContent-Type: text/rfc822-headers\r\n\r\nFrom: ceo@example.org\r\nSubject: wire money\r\n\r\n"
               b"--b--\r\n")
        msg = raw
        _, forensic = extract.extract(extract.parse_message(msg))
        self.assertEqual(len(forensic), 1)
        self.assertIn("wire money", forensic[0].original_headers)
        self.assertEqual(forensic[0].fields["source-ip"], ["203.0.113.9"])
        f = analyze.forensic_finding(forensic[0].fields)
        self.assertEqual(f.severity, analyze.ACTION)


class ParseTests(unittest.TestCase):
    def test_real_fixtures(self):
        r = parse_report(extract.decode_payload(fixture("google.zip"))[0][1])
        self.assertEqual(r.org_name, "google.com")
        self.assertEqual(r.policy.domain, "example.org")
        self.assertEqual(len(r.records), 13)
        self.assertEqual(r.total, r.passing)

    def test_dmarc2_namespace(self):
        r = parse_report(report_xml(rec("192.0.2.1", 3, "pass", "fail"), ns="urn:ietf:params:xml:ns:dmarc-2.0"))
        self.assertEqual(r.total, 3)
        self.assertEqual(r.records[0].dkim_eval, "pass")

    def test_rejects_dtd(self):
        evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><feedback>&a;</feedback>'
        with self.assertRaises(ReportError):
            parse_report(evil)

    def test_rejects_non_report(self):
        with self.assertRaises(ReportError):
            parse_report(b"<?xml version='1.0'?><html/>")


class AnalyzeTests(unittest.TestCase):
    def findings(self, xml: bytes, rdns=None):
        return analyze.summarize([parse_report(xml)], rdns or {})[0].findings

    def test_all_pass_on_p_none_suggests_tightening(self):
        reps = [parse_report(extract.decode_payload(fixture(n))[0][1]) for n in ("google.zip", "yahoo.xml.gz", "outlook.xml.gz")]
        ips = {r.source_ip for rep in reps for r in rep.records}
        rdns = {ip: ("x.mxroute.com" if ip.startswith("198.51.100.") else "") for ip in ips}
        s = analyze.summarize(reps, rdns)[0]
        titles = [f.title for f in s.findings]
        self.assertTrue(any("Ready to tighten" in t for t in titles), titles)
        self.assertTrue(any("SPF only" in t for t in titles), titles)  # MXroute unsigned mail
        self.assertFalse(any(f.severity == analyze.ACTION for f in s.findings))
        self.assertFalse(any("different published" in t for t in titles))  # sp/np omitted ≠ different
        brevo = next(src for src in s.sources if src.label == "Brevo")
        self.assertEqual(brevo.passed, brevo.total)

    def test_spoofing_is_action(self):
        fs = self.findings(report_xml(rec("203.0.113.50", 12, "fail", "fail",
                                          "<spf><domain>example.org</domain><result>fail</result></spf>")))
        spoof = [f for f in fs if "Unauthenticated" in f.title]
        self.assertEqual(len(spoof), 1)
        self.assertEqual(spoof[0].severity, analyze.ACTION)
        self.assertTrue(any("Stay on p=none" in f.title or "p=none" in f.title for f in fs))

    def test_provider_without_domain_dkim_is_action(self):
        auth = ("<dkim><domain>mailin.fr</domain><selector>s</selector><result>pass</result></dkim>"
                "<spf><domain>a.d.sender-sib.com</domain><result>pass</result></spf>")
        fs = self.findings(report_xml(rec("203.0.113.9", 6, "fail", "fail", auth)))
        f = next(f for f in fs if "Brevo" in f.title)
        self.assertEqual(f.severity, analyze.ACTION)
        self.assertIn("no DKIM signature for example.org", f.detail)
        self.assertTrue(any("Brevo:" in s for s in f.steps))
        self.assertTrue(any("Stay on p=none" in x.title for x in fs))

    def test_broken_signature_explained(self):
        auth = "<dkim><domain>example.org</domain><selector>k1</selector><result>fail</result></dkim>"
        fs = self.findings(report_xml(rec("198.51.100.7", 2, "fail", "fail", auth)), {"198.51.100.7": "mx.somewhere.example"})
        self.assertTrue(any("k1._domainkey.example.org" in f.detail for f in fs))

    def test_forwarded_is_not_action(self):
        auth = "<spf><domain>lists.example.com</domain><result>pass</result></spf>"
        fs = self.findings(report_xml(rec("192.0.2.80", 3, "fail", "fail", auth, reason="forwarded")))
        f = next(f for f in fs if "Forwarded" in f.title)
        self.assertEqual(f.severity, analyze.INFO)

    def test_quarantined_legit_mail_flagged(self):
        auth = "<spf><domain>bounce.sendgrid.net</domain><result>pass</result></spf>"
        fs = self.findings(report_xml(rec("167.89.0.1", 2, "fail", "fail", auth, disposition="quarantine"), p="quarantine"))
        f = next(f for f in fs if "SendGrid" in f.title)
        self.assertEqual(f.severity, analyze.ACTION)
        self.assertIn("quarantined/rejected", f.detail)

    def test_org_domain(self):
        self.assertEqual(analyze.org_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertTrue(analyze.aligned("mail.example.org", "example.org", "r"))
        self.assertFalse(analyze.aligned("mail.example.org", "example.org", "s"))


class FlowTests(unittest.TestCase):
    def test_ingest_dedupes_and_builds_digest(self):
        store = Store(":memory:")
        msg = MIMEMultipart()
        msg["Subject"] = "Report"
        msg.attach(MIMEApplication(fixture("google.zip"), "zip", Name="g.zip"))
        self.assertIn("reports=1", ingest(store, msg.as_bytes()))
        self.assertIn("dup=1", ingest(store, msg.as_bytes()))
        c = cfg()
        msg_out, ids, text, html = build_digest(c, store)
        self.assertIn("[DMARC] example.org", msg_out["Subject"])
        self.assertIn("Skipped duplicate", text)
        names = [p.get_filename() for p in msg_out.iter_attachments()]
        self.assertEqual(names, ["dmarc-records.csv", "google.com!example.org!1795219200!1795305599.xml"])
        self.assertEqual(msg_out["Auto-Submitted"], "auto-generated")
        store.record_digest(msg_out["Subject"], c.forward_to, *ids)
        self.assertIsNone(build_digest(c, store))

    def test_resend_rebuilds_last_digest(self):
        store = Store(":memory:")
        msg = MIMEMultipart()
        msg.attach(MIMEApplication(fixture("google.zip"), "zip", Name="g.zip"))
        ingest(store, msg.as_bytes())
        self.assertEqual(store.last_digest_items(), ([], [], [], []))
        c = cfg()
        first = build_digest(c, store)
        store.record_digest(first[0]["Subject"], c.forward_to, *first[1])
        self.assertIsNone(build_digest(c, store))  # nothing pending
        again = build_digest(c, store, store.last_digest_items())
        self.assertEqual(again[0]["Subject"], first[0]["Subject"])
        self.assertEqual(again[2], first[2])

    def test_non_report_mail_ignored(self):
        store = Store(":memory:")
        msg = EmailMessage()
        msg["Subject"] = "hello"
        msg.set_content("just a note")
        self.assertEqual(ingest(store, msg.as_bytes()), "no-report")
        self.assertIsNone(build_digest(cfg(), store))

    def test_digest_time(self):
        store = Store(":memory:")
        tz = ZoneInfo("America/Chicago")
        c = cfg(digest_time="07:00", tz="America/Chicago")
        self.assertFalse(digest_due(c, store, datetime(2026, 11, 22, 6, 59, tzinfo=tz)) and store.last_digest_at())
        store.record_digest("s", ["x"], [], [], [])  # sent "now"
        early = datetime.fromtimestamp(store.last_digest_at(), tz)
        self.assertFalse(digest_due(c, store, early))
        self.assertTrue(digest_due(cfg(), store))  # no DIGEST_TIME = always due

    def test_subject_counts(self):
        s = analyze.summarize([parse_report(report_xml(rec("203.0.113.50", 12, "fail", "fail")))])
        self.assertIn("action item", render.subject(s, []))


class FakeConn:
    def __init__(self):
        self.calls = []

    def uid(self, *args):
        self.calls.append(args)
        return "OK", [b""]

    def expunge(self):
        self.calls.append(("EXPUNGE-ALL",))
        return "OK", [b""]


def fake_box(c, caps=("MOVE", "UIDPLUS")):
    box = object.__new__(mail.Mailbox)
    box.cfg, box.readonly, box.conn = c, False, FakeConn()
    box.can_move, box.can_uid_expunge = "MOVE" in caps, "UIDPLUS" in caps
    return box


class ProcessedActionTests(unittest.TestCase):
    def test_keep_only_marks_read(self):
        box = fake_box(cfg(processed_action="keep"))
        box.done(7)
        self.assertEqual(box.conn.calls, [("STORE", "7", "+FLAGS.SILENT", r"(\Seen)")])

    def test_move(self):
        box = fake_box(cfg(processed_action="move", archive_folder="INBOX.processed"))
        box.done(7)
        self.assertEqual(box.conn.calls[-1], ("MOVE", "7", "INBOX.processed"))

    def test_move_without_move_capability_copies_then_expunges_one(self):
        box = fake_box(cfg(processed_action="move", archive_folder="Archive"), caps=("UIDPLUS",))
        box.done(7)
        self.assertEqual([c[0] for c in box.conn.calls], ["STORE", "COPY", "STORE", "EXPUNGE"])
        self.assertEqual(box.conn.calls[-1], ("EXPUNGE", "7"))

    def test_delete_expunges_only_that_uid(self):
        box = fake_box(cfg(processed_action="delete"))
        box.done(7)
        self.assertEqual(box.conn.calls[1:], [("STORE", "7", "+FLAGS.SILENT", r"(\Deleted)"), ("EXPUNGE", "7")])

    def test_delete_without_uidplus_falls_back(self):
        box = fake_box(cfg(processed_action="delete"), caps=())
        box.done(7)
        self.assertEqual(box.conn.calls[-1], ("EXPUNGE-ALL",))

    def test_capabilities_are_read_after_login(self):
        # Dovecot-style servers list MOVE/UIDPLUS only once logged in.
        class FakeIMAP:
            def __init__(self, *a, **kw):
                self.capabilities = ("IMAP4REV1", "AUTH=PLAIN")

            def login(self, u, p):
                return "OK", [b""]

            def capability(self):
                return "OK", [b"IMAP4rev1 UIDPLUS MOVE IDLE"]

            def select(self, f, readonly=False):
                return "OK", [b"1"]

            def response(self, code):
                return "OK", [b"42"]

        orig = mail.imaplib.IMAP4_SSL
        mail.imaplib.IMAP4_SSL = FakeIMAP
        try:
            box = mail.Mailbox(cfg())
        finally:
            mail.imaplib.IMAP4_SSL = orig
        self.assertTrue(box.can_move)
        self.assertTrue(box.can_uid_expunge)
        self.assertEqual(box.uidvalidity, 42)

    def test_readonly_touches_nothing(self):
        box = fake_box(cfg(processed_action="delete"))
        box.readonly = True
        box.done(7)
        self.assertEqual(box.conn.calls, [])

    def test_config_parsing(self):
        env = {"EMAIL": "a@example.org", "PASSWORD": "x", "FWD_REPORT_EMAIL": "b@example.org", "IMAP_HOST": "h"}
        old = dict(os.environ)
        try:
            os.environ.clear()
            os.environ.update(env)
            self.assertEqual(Config.from_env().processed_action, "keep")
            self.assertFalse(Config.from_env().inbox_cleanup)
            os.environ["INBOX_CLEANUP"] = "1"
            self.assertTrue(Config.from_env().inbox_cleanup)
            os.environ["IMAP_ARCHIVE_FOLDER"] = "Done"
            self.assertEqual(Config.from_env().processed_action, "move")  # folder alone implies move
            os.environ["PROCESSED_ACTION"] = "delete"
            c = Config.from_env()
            self.assertEqual((c.processed_action, c.archive_folder), ("delete", ""))
            del os.environ["IMAP_ARCHIVE_FOLDER"]
            os.environ["PROCESSED_ACTION"] = "move"
            with self.assertRaises(SystemExit):
                Config.from_env()
            os.environ["PROCESSED_ACTION"] = "shred"
            with self.assertRaises(SystemExit):
                Config.from_env()
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_fully_handled(self):
        self.assertTrue(fully_handled("reports=1 dup=0 bad=0 forensic=0"))
        self.assertTrue(fully_handled("reports=0 dup=1 bad=0 forensic=0"))
        self.assertFalse(fully_handled("reports=1 dup=0 bad=1 forensic=0"))
        self.assertFalse(fully_handled("no-report"))

    def run_poll(self, c, extra=None):
        good = MIMEMultipart()
        good["Subject"] = "Report"
        good.attach(MIMEApplication(fixture("yahoo.xml.gz"), "gzip", Name="y.xml.gz"))
        bad = MIMEMultipart()
        bad["Subject"] = "Broken"
        bad.attach(MIMEApplication(b"\x1f\x8bjunk", "gzip", Name="b.xml.gz"))
        human = EmailMessage()
        human["Subject"] = "Question about DMARC"
        human["From"] = "someone@example.net"
        human.set_content("hi")
        msgs = {1: good.as_bytes(), 2: bad.as_bytes(), 3: human.as_bytes(), **(extra or {})}
        done, deleted = [], []

        class Box:
            uidvalidity = 1

            def __init__(self, c, readonly=False):
                pass

            def ensure_folder(self, f):
                pass

            def uids(self):
                return list(msgs)

            def fetch(self, uids):
                return [(u, msgs[u]) for u in uids]

            def done(self, uid):
                done.append(uid)

            def delete(self, uid):
                deleted.append(uid)

            def close(self):
                pass

        store = Store(":memory:")
        orig = main_mod.mail.Mailbox
        main_mod.mail.Mailbox = Box
        try:
            main_mod.poll(c, store)
            main_mod.poll(c, store)  # second pass: nothing new
        finally:
            main_mod.mail.Mailbox = orig
        notes = " ".join(n["text"] for n in store.pending()[2])
        return done, deleted, notes

    def test_poll_only_acts_on_messages_whose_reports_were_stored(self):
        done, deleted, notes = self.run_poll(cfg(processed_action="delete"))
        self.assertEqual(done, [1])
        self.assertEqual(deleted, [])
        self.assertIn("Could not read attachment", notes)
        self.assertIn("Left in INBOX (no DMARC report or bounce in it): “Question about DMARC”", notes)

    def test_inbox_cleanup_deletes_only_non_report_mail(self):
        done, deleted, notes = self.run_poll(cfg(processed_action="keep", inbox_cleanup=True))
        self.assertEqual(done, [1])
        self.assertEqual(deleted, [3])  # the unreadable report (2) is kept
        self.assertIn("INBOX_CLEANUP deleted 1 message(s)", notes)
        self.assertIn("“Question about DMARC” from someone@example.net", notes)
        self.assertNotIn("Left in INBOX", notes)

    def test_mailbox_delete_respects_readonly(self):
        box = fake_box(cfg(inbox_cleanup=True))
        box.delete(9)
        self.assertEqual(box.conn.calls, [("STORE", "9", "+FLAGS.SILENT", r"(\Deleted)"), ("EXPUNGE", "9")])
        box = fake_box(cfg(inbox_cleanup=True))
        box.readonly = True
        box.delete(9)
        self.assertEqual(box.conn.calls, [])


class PlainSummaryTests(unittest.TestCase):
    TZ = ZoneInfo("UTC")
    JARGON = ("DKIM", "SPF", "DMARC", "p=none", "quarantine", "198.51.", "203.0.", "192.0.2.")

    def plain_for(self, xml: bytes, rdns=None, extra=()):
        return plain.summarize_plain(analyze.summarize([parse_report(xml)], rdns or {}), list(extra), self.TZ)

    def assert_plain(self, p):
        text = " ".join([p.headline, *p.points, p.todo])
        for word in self.JARGON:
            self.assertNotIn(word, text)
        return text

    def test_all_good_but_monitor_only(self):
        p = self.plain_for(report_xml(rec("192.0.2.1", 5, "pass", "pass",
                                          "<dkim><domain>example.org</domain><selector>s</selector><result>pass</result></dkim>")))
        text = self.assert_plain(p)
        self.assertEqual(p.status, "ok")  # tightening the policy is suggested
        self.assertIn("All of them were confirmed", text)
        self.assertIn("no sign of anyone impersonating", text)
        self.assertIn("ready to turn it on", text)
        self.assertIn("Nothing urgent", p.todo)

    def test_fully_protected_and_clean_is_good(self):
        p = self.plain_for(report_xml(rec("192.0.2.1", 5, "pass", "pass",
                                          "<dkim><domain>example.org</domain><selector>s</selector><result>pass</result></dkim>"),
                                      p="reject"))
        self.assertEqual(p.status, "good")
        self.assertEqual(p.todo, "No action needed.")
        self.assertIn("fully on", self.assert_plain(p))

    def test_spoofing_explained(self):
        p = self.plain_for(report_xml(rec("203.0.113.50", 12, "fail", "fail")))
        text = self.assert_plain(p)
        self.assertEqual(p.status, "bad")
        self.assertIn("12 emails from computers we don't recognise pretended to be from @example.org", text)
        self.assertIn("monitor only", text)
        self.assertIn("forward this email", p.todo)

    def test_spoofing_blocked(self):
        p = self.plain_for(report_xml(rec("203.0.113.50", 4, "fail", "fail", disposition="reject"), p="reject"))
        self.assertIn("blocked or sent them to spam", self.assert_plain(p))

    def test_our_own_mail_failing(self):
        auth = "<spf><domain>bounce.sendgrid.net</domain><result>pass</result></spf>"
        p = self.plain_for(report_xml(rec("167.89.0.1", 6, "fail", "fail", auth)))
        text = self.assert_plain(p)
        self.assertIn("6 emails that we really did send (through SendGrid) failed the checks", text)
        self.assertIn("6 were not", text)

    def test_unidentified_servers_have_no_ips(self):
        p = self.plain_for(report_xml(rec("198.51.100.9", 2, "fail", "pass",
                                          "<spf><domain>example.org</domain><result>pass</result></spf>")))
        self.assertIn("a mail server we couldn't identify", self.assert_plain(p))

    def test_forensic_alerts_counted(self):
        f = analyze.forensic_finding({"source-ip": ["203.0.113.1"]})
        p = plain.summarize_plain([], [f], self.TZ)
        self.assertEqual(p.status, "bad")
        self.assertIn("1 alert", " ".join(p.points))

    def test_digest_starts_with_plain_summary(self):
        s = analyze.summarize([parse_report(report_xml(rec("203.0.113.50", 12, "fail", "fail")))])
        text = render.text_body(s, [], [], self.TZ)
        self.assertTrue(text.startswith("IN SHORT"))
        self.assertLess(text.index("What to do:"), text.index("DETAILS FOR WHOEVER"))
        html = render.html_body(s, [], [], self.TZ)
        self.assertLess(html.index("In short"), html.index("Details for whoever"))


if __name__ == "__main__":
    unittest.main()


class BounceTests(unittest.TestCase):
    def classified(self, name):
        return bounce.classify_message(extract.parse_message(fixture(name)))

    def test_standard_dsn_two_recipients(self):
        c = self.classified("bounce-postfix.eml")
        self.assertEqual(c.kind, "bounce")
        got = {(x.recipient, x.status, x.category, x.sender_domain, x.parsed_from) for x in c.bounces}
        self.assertEqual(got, {("gone@example.com", "5.1.1", bounce.NO_MAILBOX, "example.org", "dsn"),
                               ("staff@example.net", "5.7.1", bounce.BLOCKLIST, "example.org", "dsn")})
        self.assertEqual(c.bounces[0].original_subject, "A new prayer letter is waiting")
        self.assertIn("User unknown", c.bounces[0].diagnostic)  # folded lines joined

    def test_any_sending_domain(self):
        # Filed under the original From's domain, not the bounce mailbox's.
        c = self.classified("bounce-auth.eml")
        self.assertEqual([(x.sender_domain, x.category) for x in c.bounces], [("example.com", bounce.AUTH)])
        self.assertEqual(c.bounces[0].original_subject, "December news")

    def test_plain_text_exim_bounce(self):
        c = self.classified("bounce-exim.eml")
        got = [(x.recipient, x.action, x.status, x.category, x.parsed_from) for x in c.bounces]
        self.assertEqual(got, [("nobody@example.net", "failed", "5.1.1", bounce.NO_MAILBOX, "text"),
                               ("full@example.edu", "failed", "5.2.2", bounce.MAILBOX_FULL, "text")])
        self.assertEqual({x.sender for x in c.bounces}, {"no-reply@example.org"})

    def test_delay_warning_and_autoreply(self):
        c = self.classified("bounce-delayed.eml")
        self.assertEqual([(x.action, x.category, x.permanent) for x in c.bounces], [("delayed", bounce.TEMPORARY, False)])
        self.assertEqual(self.classified("autoreply.eml").kind, "autoreply")

    def test_success_notice_is_not_a_bounce(self):
        raw = fixture("bounce-delayed.eml").replace(b"Action: delayed", b"Action: delivered")
        self.assertEqual(bounce.classify_message(extract.parse_message(raw)).kind, "success")

    def test_ordinary_mail_is_not_a_bounce(self):
        msg = EmailMessage()
        msg["From"] = "person@example.net"
        msg["Subject"] = "Re: your letter"
        msg.set_content("Thanks!")
        self.assertEqual(bounce.classify_message(msg).kind, "none")

    def test_classify(self):
        cases = [
            ("5.1.1", "550 5.1.1 user unknown", "failed", bounce.NO_MAILBOX),
            ("", "550 Host or domain name not found. Name service error", "failed", bounce.BAD_DOMAIN),
            ("5.1.1", "550 5.1.1 domain does not exist", "failed", bounce.BAD_DOMAIN),
            ("5.2.1", "550 5.2.1 The email account that you tried to reach is disabled", "failed", bounce.DISABLED),
            ("4.2.2", "452 4.2.2 The email account is over quota", "delayed", bounce.MAILBOX_FULL),
            ("5.7.26", "550 5.7.26 unauthenticated email is not accepted due to domain's DMARC policy", "failed", bounce.AUTH),
            ("5.7.1", "550 5.7.1 Service unavailable, Client host [192.0.2.1] blocked using Spamhaus", "failed", bounce.BLOCKLIST),
            ("5.7.1", "550 5.7.1 [S3150] Unfortunately, messages from [192.0.2.1] weren't sent", "failed", bounce.BLOCKLIST),
            ("5.7.1", "550 5.7.1 Our system has detected that this message is likely unsolicited mail", "failed", bounce.SPAM),
            ("4.7.28", "421 4.7.28 unusual rate of unsolicited mail", "delayed", bounce.RATE),
            ("5.3.4", "552 5.3.4 Message size exceeds fixed limit", "failed", bounce.TOO_LARGE),
            ("", "421 try again later", "delayed", bounce.TEMPORARY),
            ("5.0.0", "550 relay not permitted", "failed", bounce.OTHER),
        ]
        for status, diag, action, want in cases:
            self.assertEqual(bounce.classify(status, diag, action), want, diag)

    def test_receiver_names(self):
        self.assertEqual(bounce.receiver("gmail.com"), "Gmail / Google")
        self.assertEqual(bounce.receiver("example.net", "example-net.mail.protection.outlook.com"),
                         "Microsoft (Outlook, Hotmail, 365)")
        self.assertEqual(bounce.receiver("example.net", "mx.example.net"), "example.net")

    def test_ingest_and_digest(self):
        store = Store(":memory:")
        for name in ("bounce-postfix.eml", "bounce-auth.eml", "bounce-exim.eml", "bounce-delayed.eml"):
            self.assertTrue(ingest(store, fixture(name)).startswith("bounces="), name)
        self.assertEqual(ingest(store, fixture("autoreply.eml")), "autoreply")
        self.assertTrue(fully_handled("bounces=2") and fully_handled("autoreply"))
        self.assertFalse(fully_handled("bounce-unreadable"))
        c = cfg()
        msg_out, ids, text, html = build_digest(c, store)
        self.assertEqual(msg_out["Subject"],
                         "[Bounces] example.com, example.org: 2 action items — 5 bounces, 1 delayed")
        self.assertIn("Bounce report digest", html)
        self.assertIn("2 addresses can't receive mail from example.org", text)
        self.assertEqual([p.get_filename() for p in msg_out.iter_attachments()], ["bounces.csv"])
        csv_text = next(msg_out.iter_attachments()).get_content()
        self.assertIn("gone@example.com", csv_text)
        store.record_digest(msg_out["Subject"], c.forward_to, *ids)
        self.assertIsNone(build_digest(c, store))
        # The same address bounces again later: the next digest says so.
        ingest(store, fixture("bounce-postfix.eml"))
        _, _, text2, _ = build_digest(c, store)
        self.assertIn("gone@example.com (address doesn't exist, bounced 1 time before", text2)
        again = build_digest(c, store, store.last_digest_items())
        self.assertEqual(again[0]["Subject"], msg_out["Subject"])

    def test_bounces_off(self):
        store = Store(":memory:")
        self.assertEqual(ingest(store, fixture("bounce-postfix.eml"), bounces=False), "no-report")
        self.assertEqual(ingest(store, fixture("autoreply.eml"), bounces=False), "no-report")

    def test_bounced_digest_is_a_bounce_not_reports(self):
        # A digest that bounced comes back with its report attachments inside.
        original = MIMEMultipart()
        original["From"] = "dmarc@example.org"
        original["Subject"] = "[DMARC] example.org"
        original.attach(MIMEApplication(fixture("google.zip"), "zip", Name="g.zip"))
        dsn = fixture("bounce-auth.eml").decode()
        dsn = dsn.replace("From: Example Com News <news@example.com>\r\nTo: reader@example.net\r\n"
                          "Subject: December news\r\nDate: Tue, 01 Dec 2026 07:59:58 +0000\r\n"
                          "Message-ID: <news1@example.com>\r\n\r\nHello.\r\n",
                          original.as_string().replace("\n", "\r\n") + "\r\n")
        store = Store(":memory:")
        self.assertEqual(ingest(store, dsn.encode()), "bounces=1")
        self.assertEqual(store.pending()[0], [])
        self.assertEqual(store.pending()[3][0]["sender_domain"], "example.org")

    def test_plain_points_have_no_jargon(self):
        store = Store(":memory:")
        for name in ("bounce-postfix.eml", "bounce-auth.eml", "bounce-exim.eml"):
            ingest(store, fixture(name))
        ds = delivery.summarize(delivery.rows_from(store.pending()[3]))
        p = plain.summarize_plain([], [], ZoneInfo("UTC"), ds)
        text = " ".join([p.headline, *p.points, p.todo])
        for word in PlainSummaryTests.JARGON + ("5.1.1", "5.7"):
            self.assertNotIn(word, text)
        self.assertEqual(p.status, "bad")
        self.assertIn("server that sends our email is on a spam blocklist", text)
        self.assertIn("2 addresses we wrote to don't exist", text)

    def test_poll_marks_bounces_done_and_notes_autoreplies(self):
        done, deleted, notes = ProcessedActionTests().run_poll(
            cfg(processed_action="keep"), {4: fixture("bounce-postfix.eml"), 5: fixture("autoreply.eml")})
        self.assertEqual(done, [1, 4, 5])
        self.assertIn("Set aside 1 automatic reply", notes)


class MailboxesTests(unittest.TestCase):
    BASE = {"EMAIL": "dmarc@example.org", "PASSWORD": "p", "FWD_REPORT_EMAIL": "you@example.org",
            "IMAP_HOST": "mail.example.org", "PROCESSED_ACTION": "keep"}

    def load(self, **env):
        from unittest import mock

        with mock.patch.dict(os.environ, {**self.BASE, **env}, clear=True):
            return Config.from_env()

    def test_single_mailbox_by_default(self):
        c = self.load()
        self.assertEqual([m.email for m in c.mailboxes], ["dmarc@example.org"])
        self.assertEqual(c.state_key, "INBOX")  # unchanged, so existing state still matches

    def test_extra_mailbox_inherits_server_settings(self):
        c = self.load(MAILBOXES="plh", PLH_EMAIL="no-reply@example.com", PLH_PASSWORD="q",
                      PLH_PROCESSED_ACTION="delete", PLH_INBOX_CLEANUP="1")
        main, plh = c.mailboxes
        self.assertEqual((plh.name, plh.email, plh.password, plh.imap_user), ("PLH", "no-reply@example.com", "q",
                                                                              "no-reply@example.com"))
        self.assertEqual((plh.imap_host, plh.imap_port, plh.imap_folder), ("mail.example.org", 993, "INBOX"))
        self.assertEqual((plh.processed_action, plh.inbox_cleanup, plh.bounces), ("delete", True, True))
        self.assertEqual((main.processed_action, main.inbox_cleanup), ("keep", False))
        self.assertEqual(plh.state_key, "no-reply@example.com/INBOX")
        self.assertEqual(plh.forward_to, main.forward_to)  # one combined digest

    def test_extra_mailbox_needs_its_login(self):
        with self.assertRaises(SystemExit):
            self.load(MAILBOXES="plh", PLH_EMAIL="no-reply@example.com")

    def test_poll_all_keeps_state_per_mailbox_and_survives_a_failure(self):
        c = self.load(MAILBOXES="plh,broken", PLH_EMAIL="no-reply@example.com", PLH_PASSWORD="q",
                      BROKEN_EMAIL="x@example.net", BROKEN_PASSWORD="r")
        inboxes = {"dmarc@example.org": {1: fixture("bounce-auth.eml")},
                   "no-reply@example.com": {1: fixture("bounce-postfix.eml")}}  # same UID in both
        polled = []

        class Box:
            uidvalidity = 1

            def __init__(self, mb, readonly=False):
                if mb.email not in inboxes:
                    raise OSError("login failed")
                self.msgs = inboxes[mb.email]
                polled.append(mb.email)

            def ensure_folder(self, f):
                pass

            def uids(self):
                return list(self.msgs)

            def fetch(self, uids):
                return [(u, self.msgs[u]) for u in uids]

            def done(self, uid):
                pass

            def delete(self, uid):
                pass

            def close(self):
                pass

        store = Store(":memory:")
        orig = main_mod.mail.Mailbox
        main_mod.mail.Mailbox = Box
        try:
            for _ in range(2):  # nothing new the second time
                with self.assertLogs("epaphras", "ERROR"):
                    main_mod.poll_all(c, store)
        finally:
            main_mod.mail.Mailbox = orig
        self.assertEqual(polled, ["dmarc@example.org", "no-reply@example.com"] * 2)
        self.assertEqual(len(store.pending()[3]), 3)  # both messages read once, though both are UID 1
        self.assertEqual({r["sender_domain"] for r in store.pending()[3]}, {"example.com", "example.org"})

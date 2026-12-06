"""Tests for reading DMARC aggregate reports and naming their senders, without a database: the
fixture report parses into rows (no email address kept), zip, gzip and plain XML attachments are
found in a report mail, a document type or entity declaration, broken XML and oversized or bomb
attachments are refused, the 2.0 namespace reads too, senders are named only from a confirmed
host name or a passing DKIM domain, and the issues come out as expected.

Uses: worker.jobs.dmarc (parse, names, findings), core.dmarc_senders. Used by: pytest.
"""

import gzip
import io
import zipfile
from dataclasses import asdict, dataclass
from datetime import date
from email.message import EmailMessage
from pathlib import Path

import pytest

from core.dmarc_senders import base_domain, network, senders, service_for
from worker.jobs.dmarc import findings, parse
from worker.jobs.dmarc.names import Lookup, Namer, confirmed_name
from worker.jobs.dmarc.parse import ReportInvalid, parse_report, report_files, reports_in_mail

FIXTURES = Path(__file__).parent / "fixtures" / "dmarc"
GOOGLE = (FIXTURES / "google.xml").read_bytes()


def _zip(data: bytes, name: str = "google.com!harborgoods.example!1795132800.xml") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return buf.getvalue()


def _mail(name: str, ctype: str, payload: bytes) -> bytes:
    msg = EmailMessage()
    msg["From"] = "noreply-dmarc-support@google.com"
    msg["To"] = "dmarc@harborgoods.example"
    msg["Subject"] = "Report domain: harborgoods.example Submitter: google.com"
    msg.set_content("This is an aggregate report from google.com.")
    main, sub = ctype.split("/")
    msg.add_attachment(payload, maintype=main, subtype=sub, filename=name)
    return msg.as_bytes()


def test_the_fixture_report_reads_into_rows_and_keeps_no_address() -> None:
    report = parse_report(GOOGLE)
    assert (report.org, report.report_id, report.domain) == (
        "google.com",
        "17000000000000000001",
        "harborgoods.example",
    )
    assert report.policy == "quarantine" and report.day == date(2026, 11, 20)
    by_ip = {r.source_ip: r for r in report.rows}
    # The row with a broken address is skipped; the rest are read.
    assert set(by_ip) == {
        "209.85.220.41",
        "149.72.10.20",
        "185.220.101.43",
        "192.161.150.7",
        "2001:db8::25",
    }
    google = by_ip["209.85.220.41"]
    assert google.count == 120 and google.passed and google.spf_aligned and google.dkim_aligned
    bad = by_ip["185.220.101.43"]
    assert bad.disposition == "quarantine" and not bad.passed and not bad.spf_pass
    zendesk = by_ip["192.161.150.7"]
    assert zendesk.spf_aligned and not zendesk.dkim_aligned
    assert zendesk.dkim_pass and zendesk.dkim_domain == "zendesk.com"
    assert by_ip["2001:db8::25"].reason == "forwarded"
    kept = repr([asdict(r) for r in report.rows]) + repr(report)
    assert "@" not in kept and "support.google.com" not in kept


@pytest.mark.parametrize("kind", ["zip", "gzip", "xml"])
def test_report_mails_with_zip_gzip_or_xml_attachments(kind: str) -> None:
    payload, name, ctype = {
        "zip": (_zip(GOOGLE), "report.zip", "application/zip"),
        "gzip": (gzip.compress(GOOGLE), "report.xml.gz", "application/gzip"),
        "xml": (GOOGLE, "report.xml", "text/xml"),
    }[kind]
    reports, bad = reports_in_mail(_mail(name, ctype, payload))
    assert bad == 0 and len(reports) == 1
    assert reports[0].report_id == "17000000000000000001" and len(reports[0].rows) == 5


def test_a_zip_with_another_file_type_inside_gives_nothing() -> None:
    assert report_files("report.zip", "application/zip", _zip(b"hello", "readme.txt")) == []


def test_document_types_and_entities_are_refused_before_parsing() -> None:
    with pytest.raises(ReportInvalid, match="document type"):
        parse_report((FIXTURES / "xxe.xml").read_bytes())
    laughs = b'<?xml version="1.0"?><!ENTITY a "aaaa"><feedback/>'
    with pytest.raises(ReportInvalid, match="document type"):
        parse_report(laughs)


def test_malformed_reports_are_refused() -> None:
    with pytest.raises(ReportInvalid, match="well-formed"):
        parse_report((FIXTURES / "broken.xml").read_bytes())
    with pytest.raises(ReportInvalid, match="not a DMARC"):
        parse_report(b"<html><body>hi</body></html>")
    with pytest.raises(ReportInvalid, match="no reporter"):
        parse_report(b"<feedback><report_metadata/></feedback>")
    # In a mail a bad attachment is counted, not raised.
    reports, bad = reports_in_mail(_mail("x.xml", "text/xml", b"<feedback><oops"))
    assert reports == [] and bad == 1


def test_oversized_attachments_and_bombs_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parse, "MAX_ATTACHMENT", 50_000)
    monkeypatch.setattr(parse, "MAX_XML", 100_000)
    with pytest.raises(ReportInvalid, match="larger"):
        report_files("big.xml", "text/xml", b"<a>" + b"x" * 60_000 + b"</a>")
    bomb = gzip.compress(b"<feedback>" + b" " * 500_000 + b"</feedback>")
    assert len(bomb) < 50_000
    with pytest.raises(ReportInvalid, match="larger"):
        report_files("bomb.xml.gz", "application/gzip", bomb)
    zbomb = _zip(b"<feedback>" + b" " * 500_000 + b"</feedback>")
    with pytest.raises(ReportInvalid, match="too large"):
        report_files("bomb.zip", "application/zip", zbomb)
    many = io.BytesIO()
    with zipfile.ZipFile(many, "w") as z:
        for i in range(parse.MAX_ZIP_FILES + 1):
            z.writestr(f"{i}.xml", GOOGLE)
    with pytest.raises(ReportInvalid, match="too many"):
        report_files("many.zip", "application/zip", many.getvalue())
    with pytest.raises(ReportInvalid, match="can't be opened"):
        report_files("fake.zip", "application/zip", b"PK\x03\x04 not really a zip")


def test_too_many_rows_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parse, "MAX_RECORDS", 3)
    with pytest.raises(ReportInvalid, match="more than 3 rows"):
        parse_report(GOOGLE)


def test_an_address_given_as_the_reporter_name_keeps_only_its_domain() -> None:
    xml = GOOGLE.replace(
        b"<org_name>google.com</org_name>", b"<org_name>dmarc@mx.example</org_name>"
    )
    assert parse_report(xml).org == "mx.example"


def test_the_2_0_namespace_reads_too() -> None:
    xml = GOOGLE.replace(b"<feedback>", b'<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">')
    assert len(parse_report(xml).rows) == 5


def test_services_are_named_from_host_names_and_dkim_domains() -> None:
    assert service_for("mail-ed1-f45.google.com") == "Google Workspace"
    assert service_for("", "zendesk.com") == "Zendesk"
    assert service_for("o1.ptr2245.sendgrid.net") == "SendGrid"
    assert service_for("notgoogle.com") == ""  # an ending, not any text
    assert service_for("mail.harborgoods.example", "harborgoods.example") == ""
    assert base_domain("out.mail.example.co.uk") == "example.co.uk"
    assert network("45.141.215.9") == "45.141.215.0/24"


def test_a_reverse_name_counts_only_when_it_points_back() -> None:
    def dns(answers: dict[tuple[str, str], list[str]]) -> Lookup:
        return lambda name, rtype: answers.get((name, rtype), [])

    ptr = ("41.220.85.209.in-addr.arpa.", "PTR")
    good = dns(
        {ptr: ["mail-ed1-f41.google.com"], ("mail-ed1-f41.google.com", "A"): ["209.85.220.41"]}
    )
    assert confirmed_name("209.85.220.41", good) == "mail-ed1-f41.google.com"
    liar = dns({ptr: ["mail-ed1-f41.google.com"], ("mail-ed1-f41.google.com", "A"): ["8.8.8.8"]})
    assert confirmed_name("209.85.220.41", liar) == ""
    namer = Namer(good, max_lookups=1)
    assert namer.name("209.85.220.41")[0] == "mail-ed1-f41.google.com"
    assert namer.name("209.85.220.41")[0] == "mail-ed1-f41.google.com"  # asked once
    assert namer.name("1.2.3.4") == ("", "")  # out of lookups


@dataclass
class _Row:
    source_ip: str
    count: int
    spf_aligned: bool
    dkim_aligned: bool
    dkim_pass: bool = False
    hostname: str = ""
    service: str = ""
    country: str = ""
    disposition: str = "none"
    reason: str = ""
    day: date = date(2026, 11, 20)


def _rows() -> list[_Row]:
    """The fixture's rows as the job stores them: Google and SendGrid named by host name, Zendesk
    by its DKIM domain, the rest unnamed."""
    named = {
        "209.85.220.41": ("mail-ed1-f41.google.com", "Google Workspace"),
        "149.72.10.20": ("o1.ptr1.sendgrid.net", "SendGrid"),
        "192.161.150.7": ("", "Zendesk"),
    }
    out = []
    for r in parse_report(GOOGLE).rows:
        host, service = named.get(r.source_ip, ("", ""))
        out.append(
            _Row(
                r.source_ip,
                r.count,
                r.spf_aligned,
                r.dkim_aligned,
                r.dkim_pass,
                host,
                service,
                "DE" if r.source_ip.startswith("185.") else "",
                r.disposition,
                r.reason,
            )
        )
    return out


def test_senders_group_rows_and_split_known_from_unknown() -> None:
    found = {s.key: s for s in senders(_rows())}
    google = found["service:Google Workspace"]
    assert google.known and google.passed == 120 and google.failed == 0
    unknown = found["net:185.220.101.0/24"]
    assert not unknown.known and unknown.name == "" and unknown.where == "185.220.101.43"
    assert unknown.quarantined == 30 and unknown.country == "DE"
    assert unknown.first_failed == unknown.last_failed == date(2026, 11, 20)
    forwarded = found["net:2001:db8::/48"]
    assert forwarded.forwarded == 3 and forwarded.unforwarded_failed == 0
    zendesk = found["service:Zendesk"]
    assert zendesk.passed == 15 and zendesk.dkim_aligned == 0 and zendesk.signed_other == 15


def test_findings_name_unknown_senders_and_unaligned_services() -> None:
    out = {f.check_id: f for f in findings.findings_for("harborgoods.example", _rows())}
    unknown = out[findings.UNKNOWN]
    assert unknown.severity == "medium" and unknown.location == "harborgoods.example"
    assert unknown.evidence["senders"] == 1 and unknown.evidence["messages"] == 30
    assert unknown.evidence["listed"][0]["sender"] == "185.220.101.43"
    dkim = out[findings.DKIM_UNALIGNED]
    assert dkim.title == "Zendesk signs mail with its own DKIM key, not yours"
    assert dkim.location == "harborgoods.example#zendesk" and dkim.severity == "info"
    assert findings.SERVICE_FAILS not in out  # forwarded mail never counts against anyone
    assert "@" not in repr(list(out.values()))


def test_a_known_service_that_fails_dmarc_is_an_issue() -> None:
    rows = [
        _Row("149.72.10.20", 50, False, False, service="SendGrid", disposition="quarantine"),
        _Row("149.72.10.21", 10, True, True, service="SendGrid"),
    ]
    out = {f.check_id: f for f in findings.findings_for("harborgoods.example", rows)}
    fails = out[findings.SERVICE_FAILS]
    assert fails.title == "SendGrid mail fails DMARC for harborgoods.example"
    assert fails.evidence["passed_percent"] == 16.7 and findings.UNKNOWN not in out


def test_an_empty_reporter_name_falls_back_to_its_address_domain() -> None:
    xml = GOOGLE.replace(b"<org_name>google.com</org_name>", b"<org_name></org_name>")
    report = parse_report(xml)
    assert report.org == "google.com" and report.rows  # the domain only, never the address
    assert "noreply" not in str(asdict(report))
    with pytest.raises(ReportInvalid, match="no reporter"):
        parse_report(xml.replace(b"<email>noreply-dmarc-support@google.com</email>", b"<email/>"))


def test_a_gzip_with_bytes_after_it_still_reads() -> None:
    padded = gzip.compress(GOOGLE) + b"\r\n--trailing mime bytes--\r\n"
    (xml,) = report_files("report.xml.gz", "application/gzip", padded)
    assert xml == GOOGLE
    with pytest.raises(ReportInvalid, match="can't be opened"):
        report_files("cut.xml.gz", "application/gzip", gzip.compress(GOOGLE)[:-30])
    with pytest.raises(ReportInvalid, match="can't be opened"):
        report_files("junk.xml.gz", "application/gzip", b"\x1f\x8b not gzip at all")

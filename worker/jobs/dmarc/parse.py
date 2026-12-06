"""Reads DMARC aggregate reports (RFC 7489 appendix C, and the 2.0 draft's namespace) out of one
report mail: the zip, gzip or XML attachments, then the XML itself, safely. A document type or
entity declaration is refused before parsing, attachments and unpacked files have size caps, a zip
may hold only a few files, and a report only so many rows. Only sending sources and counts are
kept: never an email address, a subject or any message text.
Uses: the standard library (email, zipfile, zlib, xml.etree, ipaddress). Used by: worker.jobs.dmarc.
"""

import io
import ipaddress
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from typing import Protocol
from xml.etree import ElementTree as ET  # noqa: S405  # DOCTYPE and ENTITY refused before parsing

MAX_MAIL = 10 * 1024 * 1024  # one report mail as fetched
MAX_ATTACHMENT = 5 * 1024 * 1024  # one attachment, still packed
MAX_XML = 20 * 1024 * 1024  # one report once unpacked
MAX_ZIP_FILES = 5
MAX_RECORDS = 5000
MAX_COUNT = 10**9
MAX_TEXT = 255
REPORT_TYPES = {"application/zip", "application/x-zip-compressed", "application/gzip"}
REPORT_TYPES |= {"application/x-gzip", "text/xml", "application/xml", "application/octet-stream"}
_DECLARATION = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
PASSED = "pass"  # the result word in a report


class _Reader(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


class ReportInvalid(ValueError):
    """The attachment or the XML can't be read as a DMARC aggregate report."""


@dataclass(frozen=True)
class Row:
    """One <record>: a sending IP and what happened to its messages. Domains only, no addresses."""

    source_ip: str
    count: int
    disposition: str  # none, quarantine or reject
    spf_aligned: bool  # policy_evaluated/spf: SPF passed for the From domain
    dkim_aligned: bool  # policy_evaluated/dkim: DKIM passed for the From domain
    spf_pass: bool  # auth_results/spf: SPF passed for any domain
    dkim_pass: bool  # auth_results/dkim: a signature passed for any domain
    dkim_domain: str  # the domain of the first passing signature ("" with none)
    header_from: str
    reason: str = ""  # policy_evaluated/reason/type: forwarded, mailing_list, local_policy...

    @property
    def passed(self) -> bool:
        return self.spf_aligned or self.dkim_aligned


@dataclass
class Report:
    org: str
    report_id: str
    begin: datetime
    end: datetime
    domain: str  # policy_published/domain
    policy: str  # policy_published/p
    rows: list[Row] = field(default_factory=list)

    @property
    def day(self) -> date:
        """The day the report counts for: where most of its window falls (reports usually run
        midnight to midnight UTC)."""
        middle = self.begin + (self.end - self.begin) / 2
        return middle.date()


def _cap(data: bytes, limit: int, what: str) -> bytes:
    if len(data) > limit:
        raise ReportInvalid(f"{what} is larger than {limit // (1024 * 1024)} MB")
    return data


def _read_capped(stream: _Reader, limit: int, what: str) -> bytes:
    """Read at most limit bytes: a bomb that unpacks to more is refused, not read on."""
    data = stream.read(limit + 1)
    return _cap(data, limit, what)


def report_files(name: str, content_type: str, payload: bytes) -> list[bytes]:
    """The report XML documents in one attachment (a zip may hold a few)."""
    _cap(payload, MAX_ATTACHMENT, "The attachment")
    lower = name.lower()
    if lower.endswith(".zip") or payload[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as z:
                members = [i for i in z.infolist() if not i.is_dir()]
                if len(members) > MAX_ZIP_FILES:
                    raise ReportInvalid("The zip holds too many files")
                out = []
                for info in members:
                    if not info.filename.lower().endswith(".xml"):
                        continue
                    if info.file_size > MAX_XML:
                        raise ReportInvalid("A file in the zip is too large once unpacked")
                    with z.open(info) as f:  # the header's size can lie: read with the cap
                        out.append(_read_capped(f, MAX_XML, "A file in the zip"))
                return out
        except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, EOFError) as exc:
            raise ReportInvalid("The zip can't be opened") from exc
    if lower.endswith((".gz", ".gzip")) or payload[:2] == b"\x1f\x8b":
        # The first gzip member only: some senders (Mimecast) add bytes after it, which
        # gzip.GzipFile refuses.
        unpack = zlib.decompressobj(wbits=31)
        try:
            xml = unpack.decompress(payload, MAX_XML + 1)
        except zlib.error as exc:
            raise ReportInvalid("The gzip file can't be opened") from exc
        _cap(xml, MAX_XML, "The unpacked report")
        if not unpack.eof:
            raise ReportInvalid("The gzip file can't be opened: it ends too early")
        return [xml]
    if lower.endswith(".xml") or "xml" in content_type:
        return [_cap(payload, MAX_XML, "The report")]
    return []


def attachments(raw: bytes) -> list[tuple[str, str, bytes]]:
    """(file name, content type, bytes) of each part of the mail that may be a report. Nothing
    else of the mail is read."""
    _cap(raw, MAX_MAIL, "The mail")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    assert isinstance(msg, EmailMessage)
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename() or ""
        ctype = part.get_content_type().lower()
        if ctype not in REPORT_TYPES and not name.lower().endswith((".zip", ".gz", ".xml")):
            continue
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes) and payload:
            out.append((name, ctype, payload))
    return out


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(el: ET.Element | None, *path: str) -> ET.Element | None:
    for name in path:
        if el is None:
            return None
        el = next((c for c in el if _local(c.tag) == name), None)
    return el


def _children(el: ET.Element | None, name: str) -> list[ET.Element]:
    return [] if el is None else [c for c in el if _local(c.tag) == name]


def _text(el: ET.Element | None, *path: str) -> str:
    found = _child(el, *path)
    text = (found.text or "").strip() if found is not None else ""
    return "".join(c for c in text if c.isprintable())[:MAX_TEXT]


def _when(value: str, what: str) -> datetime:
    try:
        return datetime.fromtimestamp(int(value), tz=UTC)
    except (ValueError, OverflowError, OSError) as exc:
        raise ReportInvalid(f"The report's {what} time can't be read") from exc


def _row(record: ET.Element) -> Row | None:
    row = _child(record, "row")
    try:
        ip = str(ipaddress.ip_address(_text(row, "source_ip")))
    except ValueError:
        return None
    try:
        count = max(0, min(int(_text(row, "count") or "0"), MAX_COUNT))
    except ValueError:
        return None
    evaluated = _child(row, "policy_evaluated")
    auth = _child(record, "auth_results")
    dkim_domain = ""
    dkim_pass = False
    for sig in _children(auth, "dkim"):
        if _text(sig, "result").lower() == PASSED:
            dkim_pass = True
            dkim_domain = dkim_domain or _text(sig, "domain").lower().rpartition("@")[2]
    spf_pass = any(_text(s, "result").lower() == PASSED for s in _children(auth, "spf"))
    return Row(
        source_ip=ip,
        count=count,
        disposition=(_text(evaluated, "disposition").lower() or "none")[:16],
        spf_aligned=_text(evaluated, "spf").lower() == PASSED,
        dkim_aligned=_text(evaluated, "dkim").lower() == PASSED,
        spf_pass=spf_pass,
        dkim_pass=dkim_pass,
        dkim_domain=dkim_domain,
        header_from=_text(record, "identifiers", "header_from").lower(),
        reason=_text(evaluated, "reason", "type").lower()[:32],
    )


def parse_report(xml: bytes) -> Report:
    """One aggregate report. The reporter's contact addresses are never kept: with no org_name,
    only the domain of its report address is."""
    _cap(xml, MAX_XML, "The report")
    if _DECLARATION.search(xml):
        raise ReportInvalid("The report declares a document type or entities")
    try:
        root = ET.fromstring(xml)  # noqa: S314  # see _DECLARATION above
    except ET.ParseError as exc:
        raise ReportInvalid("The report is not well-formed XML") from exc
    if _local(root.tag) != "feedback":
        raise ReportInvalid("This is not a DMARC aggregate report")
    meta = _child(root, "report_metadata")
    published = _child(root, "policy_published")
    # A reporter may write an address as its name: only the domain part is kept (rule 18). With
    # no name, the domain of its report address stands in (the address itself is not kept).
    org = _text(meta, "org_name") or _text(meta, "email")
    org, report_id = org.rpartition("@")[2], _text(meta, "report_id")
    domain = _text(published, "domain").lower().rstrip(".")
    if not org or not report_id or not domain:
        raise ReportInvalid("The report has no reporter, report id or domain")
    records = _children(root, "record")
    if len(records) > MAX_RECORDS:
        raise ReportInvalid(f"The report has more than {MAX_RECORDS} rows")
    report = Report(
        org=org,
        report_id=report_id,
        begin=_when(_text(meta, "date_range", "begin"), "start"),
        end=_when(_text(meta, "date_range", "end"), "end"),
        domain=domain,
        policy=_text(published, "p").lower()[:16],
    )
    report.rows = [r for r in (_row(rec) for rec in records) if r is not None and r.count > 0]
    return report


def reports_in_mail(raw: bytes) -> tuple[list[Report], int]:
    """Every report in one mail, and how many attachments couldn't be read."""
    found: list[Report] = []
    bad = 0
    for name, ctype, payload in attachments(raw):
        try:
            for xml in report_files(name, ctype, payload):
                found.append(parse_report(xml))
        except ReportInvalid:
            bad += 1
    return found, bad

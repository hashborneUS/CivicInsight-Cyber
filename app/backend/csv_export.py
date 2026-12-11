"""Export the complete filtered cohort for viewing in a spreadsheet."""
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from io import StringIO

from sqlalchemy import select

from .database import IngestionRun, Vulnerability
from .enrichment import EvidenceContext, evidence_csv


RECORD_FIELDS = (
    "cve_id", "description", "published", "modified", "published_year",
    "status", "severity", "score", "cvss_version", "metric_source", "vector",
)
EVIDENCE_FIELDS = (
    "kev_status", "kev_date_added", "kev_source_date", "epss_probability", "epss_percentile", "epss_date",
    "kev_source_sha256", "kev_source_url", "kev_retrieved_at", "epss_source_sha256", "epss_source_url", "epss_retrieved_at",
)
FIELDS = RECORD_FIELDS + EVIDENCE_FIELDS + (
    "nvd_url", "latest_import_sha256", "latest_import_source",
    "latest_imported_at_utc", "exported_at_utc", "keyword_filter", "severity_filter",
    "publication_year_filter", "kev_filter", "minimum_epss_probability_filter",
)


@dataclass
class CsvExport:
    content: str
    record_count: int
    source_sha256: str
    exported_at: str


def spreadsheet_value(value):
    """Keep nulls blank and prevent formula-like text from starting a CSV cell.

    The tab prefix is deliberate and remains part of the exported text. The
    JSON API preserves the original value. Spreadsheet behavior varies, so
    this export is intended for human review rather than lossless re-import.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        return value
    trimmed = value.lstrip(" \t\r\n\x00")
    if trimmed.startswith(tuple("=+-@＝＋－＠")):
        return "\t" + value
    if value.startswith(("\t", "\r", "\n", "\x00")):
        return "'" + value
    return value


def build_csv(session, query, keyword, severity, year, kev="", min_epss=None):
    exported_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    last_import = session.scalars(
        select(IngestionRun).order_by(IngestionRun.id.desc()).limit(1)
    ).first()
    checksum = last_import.source_sha256 if last_import else ""
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=FIELDS, quoting=csv.QUOTE_ALL)
    writer.writeheader()
    records = session.scalars(query.order_by(
        Vulnerability.score.desc().nulls_last(), Vulnerability.cve_id
    )).all()
    evidence = EvidenceContext(session, [row.cve_id for row in records])
    record_count = 0
    for record in records:
        values = {key: getattr(record, key) for key in RECORD_FIELDS}
        values.update(evidence_csv(evidence, record.cve_id))
        values.update({
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{record.cve_id}",
            "latest_import_sha256": checksum,
            "latest_import_source": last_import.source_url if last_import else "",
            "latest_imported_at_utc": last_import.imported_at if last_import else "",
            "exported_at_utc": exported_at,
            "keyword_filter": keyword.strip(),
            "severity_filter": severity.upper(),
            "publication_year_filter": year,
            "kev_filter": kev,
            "minimum_epss_probability_filter": min_epss,
        })
        writer.writerow({key: spreadsheet_value(value) for key, value in values.items()})
        record_count += 1
    # The BOM lets common desktop spreadsheet programs recognize UTF-8.
    return CsvExport("\ufeff" + output.getvalue(), record_count, checksum, exported_at)

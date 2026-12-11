"""Import dated public evidence without changing the saved NVD records."""
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .database import EnrichmentRun, EpssScore, KevEvidence, ROOT, Vulnerability
from .ingest import CVE_PATTERN

KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
EPSS_URL = "https://www.first.org/epss/"
SOURCE_DIR = ROOT / "data/enrichment"


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_date(value, field):
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an ISO date")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as error:
        raise ValueError(f"Invalid {field}") from error
    if parsed.isoformat() != value:
        raise ValueError(f"Invalid {field}")
    return value


def parse_timestamp(value, field):
    if not isinstance(value, str):
        raise ValueError(f"{field} must include its timezone")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"Invalid {field}") from error
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include its timezone")
    return parsed.astimezone(timezone.utc)


def fraction(value, field):
    if isinstance(value, bool):
        raise ValueError(f"Invalid {field}")
    try:
        number = Decimal(str(value))
    except InvalidOperation as error:
        raise ValueError(f"Invalid {field}") from error
    if not number.is_finite() or number < 0 or number > 1:
        raise ValueError(f"{field} must be between 0 and 1")
    return float(number)


def source_file(folder, item, provider):
    filename = item.get("file", "")
    if not isinstance(filename, str) or Path(filename).name != filename:
        raise ValueError("Source filenames must stay inside the evidence folder")
    path = folder / filename
    if path.resolve().parent != folder.resolve():
        raise ValueError("Invalid source path")
    raw = path.read_bytes()
    if len(raw) > 8_000_000:
        raise ValueError("Source file exceeds the size limit")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != item.get("sha256"):
        raise ValueError(f"{provider} source hash does not match the manifest")
    url = urlparse(item.get("source_url", ""))
    valid = (
        url.hostname == "www.cisa.gov" and url.path == "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        or url.hostname == "raw.githubusercontent.com" and url.path.startswith("/cisagov/kev-data/")
    ) if provider == "kev" else (
        url.hostname == "api.first.org" and url.path.rstrip("/") == "/data/v1/epss"
    )
    if url.scheme != "https" or url.username or url.password or not valid:
        raise ValueError(f"Unexpected {provider} source URL")
    parse_timestamp(item.get("retrieved_at"), "retrieval time")
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise ValueError("Source must contain a JSON object")
    return document, digest


def kev_rows(document):
    rows = document.get("vulnerabilities")
    if not isinstance(rows, list) or not rows or type(document.get("count")) is not int or document["count"] != len(rows):
        raise ValueError("Incomplete KEV catalog: count does not match the supplied rows")
    released = parse_timestamp(document.get("dateReleased"), "catalog release time")
    version = document.get("catalogVersion")
    if not isinstance(version, str) or not version:
        raise ValueError("KEV catalog version is missing")
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid KEV record")
        cve = row.get("cveID", "")
        if not isinstance(cve, str) or not CVE_PATTERN.fullmatch(cve) or cve in result:
            raise ValueError("Invalid or duplicate KEV identifier")
        added = parse_date(row.get("dateAdded"), "KEV date added")
        due = parse_date(row.get("dueDate"), "KEV due date")
        if added > released.date().isoformat():
            raise ValueError("KEV addition date is later than the catalog release")
        fields = {"vendor": "vendorProject", "product": "product", "vulnerability_name": "vulnerabilityName", "required_action": "requiredAction"}
        values = {}
        for target, original in fields.items():
            value = row.get(original)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Missing KEV {original}")
            values[target] = value
        for target, original in (("ransomware_use", "knownRansomwareCampaignUse"), ("notes", "notes")):
            value = row.get(original, "Unknown" if target == "ransomware_use" else "")
            if not isinstance(value, str):
                raise ValueError(f"Invalid KEV {original}")
            values[target] = value
        result[cve] = {**values, "date_added": added, "due_date": due}
    return result, document["dateReleased"], version


def epss_rows(documents, requested):
    if not isinstance(requested, list) or not requested:
        raise ValueError("EPSS requires a requested CVE list")
    if any(not isinstance(cve, str) or not CVE_PATTERN.fullmatch(cve) for cve in requested):
        raise ValueError("Invalid requested EPSS identifier")
    if len(requested) != len(set(requested)):
        raise ValueError("EPSS requires distinct requested identifiers")
    result, dates = {}, set()
    for document in documents:
        rows = document.get("data")
        if document.get("status") != "OK" or not isinstance(rows, list):
            raise ValueError("FIRST did not return a successful EPSS response")
        if int(document.get("total", -1)) != len(rows) or int(document.get("offset", -1)) != 0:
            raise ValueError("Incomplete EPSS response")
        for row in rows:
            cve = row.get("cve") if isinstance(row, dict) else None
            if cve not in requested or cve in result:
                raise ValueError("Unexpected or duplicate EPSS identifier")
            score_date = parse_date(row.get("date"), "EPSS score date")
            dates.add(score_date)
            result[cve] = {"probability": fraction(row.get("epss"), "EPSS probability"),
                           "percentile": fraction(row.get("percentile"), "EPSS percentile"),
                           "score_date": score_date}
    if len(dates) != 1:
        raise ValueError("EPSS responses must use one common score date")
    return result, dates.pop()


def latest_run(session, provider):
    return session.scalars(select(EnrichmentRun).where(EnrichmentRun.provider == provider).order_by(EnrichmentRun.id.desc()).limit(1)).first()


def import_enrichment(engine, folder=SOURCE_DIR):
    folder = Path(folder)
    manifest = json.loads((folder / "manifest.json").read_text())
    kev_item = manifest["kev"]
    document, kev_hash = source_file(folder, kev_item, "kev")
    kev, kev_date, kev_version = kev_rows(document)
    documents, hashes = [], []
    for item in manifest["epss"]["files"]:
        document, checksum = source_file(folder, item, "epss")
        documents.append(document)
        hashes.append(checksum)
    epss, epss_date = epss_rows(documents, manifest["epss"]["requested_cves"])
    if epss_date != manifest["epss"].get("score_date"):
        raise ValueError("EPSS score date differs from the manifest")
    epss_hash = hashlib.sha256("\n".join(hashes).encode()).hexdigest()
    specs = [
        ("kev", KevEvidence, kev, kev_date, kev_hash, kev_version, kev_item["source_url"], kev_item["retrieved_at"], "full_catalog"),
        ("epss", EpssScore, epss, epss_date, epss_hash, None, "https://api.first.org/data/v1/epss", manifest["epss"]["retrieved_at"], "requested_cohort"),
    ]
    outcomes = {}
    with Session(engine) as session, session.begin():
        ids = set(session.scalars(select(Vulnerability.cve_id)))
        for provider, model, rows, source_date, checksum, version, url, retrieved, coverage in specs:
            previous = latest_run(session, provider)
            if previous and source_date < previous.source_date:
                raise ValueError(f"Refusing an older {provider} source")
            if previous and checksum == previous.source_sha256:
                outcomes[provider] = {"unchanged": True, "matched_records": previous.matched_records}
                continue
            parse_timestamp(retrieved, "retrieval time")
            run = EnrichmentRun(provider=provider, source_date=source_date, retrieved_at=retrieved,
                                imported_at=utc_now(), source_url=url, source_sha256=checksum,
                                source_version=version, source_records=len(rows),
                                matched_records=len(ids & rows.keys()), coverage=coverage)
            session.add(run)
            session.flush()
            session.execute(delete(model))
            session.add_all(model(cve_id=cve, run_id=run.id, **values) for cve, values in rows.items() if cve in ids)
            outcomes[provider] = {"unchanged": False, "source_date": source_date,
                                  "source_records": len(rows), "matched_records": run.matched_records}
    return outcomes


def snapshot_metadata(session):
    result = {}
    for provider in ("kev", "epss"):
        run = latest_run(session, provider)
        result[provider] = {key: getattr(run, key) for key in (
            "source_date", "retrieved_at", "source_url", "source_sha256", "source_version",
            "source_records", "matched_records", "coverage"
        )} if run else None
    return result


class EvidenceContext:
    def __init__(self, session, cve_ids):
        self.runs = {provider: latest_run(session, provider) for provider in ("kev", "epss")}
        self.kev = {row.cve_id: row for row in session.scalars(select(KevEvidence).where(KevEvidence.cve_id.in_(cve_ids)))}
        self.epss = {row.cve_id: row for row in session.scalars(select(EpssScore).where(EpssScore.cve_id.in_(cve_ids)))}

    def for_cve(self, cve_id, detail=False):
        kev_run, epss_run = self.runs["kev"], self.runs["epss"]
        kev, epss = self.kev.get(cve_id), self.epss.get(cve_id)
        kev = kev if kev and kev_run and kev.run_id == kev_run.id else None
        epss = epss if epss and epss_run and epss.run_id == epss_run.id else None
        kev_state = "listed" if kev else "not_listed" if kev_run and kev_run.coverage == "full_catalog" else "unknown"
        result = {
            "kev_status": kev_state, "kev_date_added": kev.date_added if kev else None,
            "kev_source_date": kev_run.source_date if kev_run else None,
            "epss_probability": epss.probability if epss else None,
            "epss_percentile": epss.percentile if epss else None,
            "epss_date": epss.score_date if epss else None,
        }
        if detail:
            result["kev_evidence"] = {key: getattr(kev, key) for key in (
                "vendor", "product", "vulnerability_name", "required_action", "due_date", "ransomware_use", "notes"
            )} if kev else None
            result["evidence_sources"] = {
                provider: {"source_url": run.source_url, "source_date": run.source_date,
                           "retrieved_at": run.retrieved_at, "sha256": run.source_sha256}
                if run else None for provider, run in self.runs.items()
            }
        return result


def evidence_csv(context, cve_id):
    values = context.for_cve(cve_id)
    for provider, run in context.runs.items():
        values[f"{provider}_source_sha256"] = run.source_sha256 if run else None
        values[f"{provider}_source_url"] = run.source_url if run else None
        values[f"{provider}_retrieved_at"] = run.retrieved_at if run else None
    return values

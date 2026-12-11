"""Validate and atomically import a saved NVD API 2.0 response."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from .database import Base, CVSSMetric, IngestionRun, Vulnerability, ROOT, get_engine

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN")
SOURCE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=2024-01-01T00:00:00.000&pubEndDate=2024-01-02T23:59:59.999&resultsPerPage=2000"


def utc_string(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def severity_for_score(score):
    if score is None:
        return "UNKNOWN"
    if not 0 <= score <= 10:
        raise ValueError("CVSS score must fall between zero and ten")
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW" if score > 0 else "NONE"


def normalize(cve):
    identifier = cve["id"].upper()
    if not CVE_PATTERN.fullmatch(identifier):
        raise ValueError("Invalid CVE identifier in snapshot")
    published = utc_string(cve["published"])
    modified = utc_string(cve["lastModified"])
    metrics = []
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0")):
        for metric in cve.get("metrics", {}).get(key, []):
            metrics.append({"version": version, "source": metric.get("source", "unknown"),
                            "metric_type": metric.get("type", "Secondary"), "payload": metric})
    # Use v3.1, then v3.0, then v4.0. Prefer primary NVD metrics within a version.
    # Preserve v2 metrics for provenance, but do not apply the v3/v4 rating scale to v2.
    candidates = [m for m in metrics if m["version"] != "2.0" and isinstance(m["payload"].get("cvssData", {}).get("baseScore"), (int, float))]
    priority = {"3.1": 0, "3.0": 1, "4.0": 2}
    candidates.sort(key=lambda m: (priority[m["version"]], m["metric_type"] != "Primary", m["source"] != "nvd@nist.gov", m["source"]))
    chosen = candidates[0] if candidates else None
    score = float(chosen["payload"]["cvssData"]["baseScore"]) if chosen else None
    references = []
    for item in cve.get("references", []):
        url = item.get("url", "")
        parts = urlsplit(url)
        if parts.scheme == "https" and parts.hostname and not parts.username and url not in references:
            references.append(url)
    values = dict(cve_id=identifier,
                  description=next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "English description unavailable."),
                  published=published, modified=modified, published_year=int(published[:4]),
                  status=cve.get("vulnStatus", "Unknown"), severity=severity_for_score(score), score=score,
                  cvss_version=chosen["version"] if chosen else None,
                  metric_source=chosen["source"] if chosen else None,
                  vector=chosen["payload"]["cvssData"].get("vectorString") if chosen else None,
                  references_json=references)
    return values, metrics


def import_snapshot(engine, snapshot_path=None, source_url=None):
    path = Path(snapshot_path or ROOT / "data/nvd_snapshot.json")
    raw = path.read_bytes()
    document = json.loads(raw)
    if not isinstance(document.get("vulnerabilities"), list):
        raise ValueError("Expected an NVD vulnerabilities array")
    normalized = []
    rejected = 0
    for item in document["vulnerabilities"]:
        cve = item["cve"]
        if cve.get("vulnStatus", "").lower() == "rejected":
            rejected += 1
            # A later rejected record removes an earlier accepted record during this import.
            normalized.append((cve["id"].upper(), None))
        else:
            normalized.append(normalize(cve))
    Base.metadata.create_all(engine)
    counts = {"inserted": 0, "updated": 0, "unchanged": 0, "rejected": rejected}
    with Session(engine) as session, session.begin():
        for values, metrics in normalized:
            if metrics is None:
                old = session.get(Vulnerability, values)
                if old:
                    session.delete(old)
                continue
            old = session.get(Vulnerability, values["cve_id"])
            if old and old.modified > values["modified"]:
                counts["unchanged"] += 1
                continue
            existing_metrics = [{"version": m.version, "source": m.source, "metric_type": m.metric_type, "payload": m.payload} for m in old.metrics] if old else []
            if old and all(getattr(old, key) == value for key, value in values.items()) and existing_metrics == metrics:
                counts["unchanged"] += 1
                continue
            row = old or Vulnerability(**values)
            if old:
                for key, value in values.items():
                    setattr(row, key, value)
                row.metrics.clear()
            for metric in metrics:
                row.metrics.append(CVSSMetric(**metric))
            session.add(row)
            session.flush()
            counts["updated" if old else "inserted"] += 1
        origin = source_url or (SOURCE_URL if path.resolve() == (ROOT / "data/nvd_snapshot.json").resolve() else "Local NVD 2.0 JSON import")
        run = IngestionRun(imported_at=datetime.now(timezone.utc).isoformat(), source_url=origin,
                           source_sha256=hashlib.sha256(raw).hexdigest(), raw_records=len(document["vulnerabilities"]), **counts)
        session.add(run)
    return {"raw_records": len(document["vulnerabilities"]), **counts, "sha256": hashlib.sha256(raw).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path)
    args = parser.parse_args()
    print(json.dumps(import_snapshot(get_engine(), args.snapshot), indent=2))

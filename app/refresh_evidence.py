"""Download public evidence for the saved cohort. Restart the app to import it."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from backend.enrichment import SOURCE_DIR, epss_rows, kev_rows, parse_date
from backend.database import ROOT

KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/refs/heads/develop/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"


def fetch(url):
    request = Request(url, headers={"User-Agent": "CivicInsight-Course-Prototype/1.2", "Accept": "application/json"})
    with urlopen(request, timeout=30) as response:
        raw = response.read(8_000_001)
    if len(raw) > 8_000_000:
        raise ValueError("Evidence response exceeds the size limit")
    document = json.loads(raw)
    return raw, document


def refresh(score_date=None, destination=SOURCE_DIR):
    snapshot = json.loads((ROOT / "data/nvd_snapshot.json").read_text())
    cves = sorted(row["cve"]["id"] for row in snapshot["vulnerabilities"]
                  if row["cve"].get("vulnStatus", "").lower() != "rejected")
    if len(cves) != len(set(cves)):
        raise ValueError("The NVD cohort contains duplicate identifiers")
    try:
        kev_raw, kev = fetch(KEV_FEED)
        kev_url = KEV_FEED
    except Exception as error:
        print(f"Primary CISA feed unavailable ({type(error).__name__}); using CISA's official GitHub mirror.")
        kev_raw, kev = fetch(KEV_MIRROR)
        kev_url = KEV_MIRROR
    kev_records, released, _ = kev_rows(kev)
    retrieved = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if score_date is None:
        _, probe = fetch(EPSS_API + "?" + urlencode({"cve": cves[0]}))
        if not probe.get("data"):
            raise ValueError("FIRST did not provide a date for the requested cohort")
        score_date = probe["data"][0]["date"]
    parse_date(score_date, "requested EPSS date")
    pending, files, documents = {}, [], []
    for index, start in enumerate(range(0, len(cves), 50), 1):
        params = {"cve": ",".join(cves[start:start + 50]), "date": score_date, "limit": 1000}
        url = EPSS_API + "?" + urlencode(params)
        raw, document = fetch(url)
        checksum = hashlib.sha256(raw).hexdigest()
        filename = f"epss_{score_date}_{index:02d}_{checksum[:12]}.json"
        pending[filename] = raw
        files.append({"file": filename, "source_url": url, "sha256": checksum,
                      "retrieved_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")})
        documents.append(document)
    epss, returned_date = epss_rows(documents, cves)
    if returned_date != score_date:
        raise ValueError("FIRST returned a different score date")
    kev_checksum = hashlib.sha256(kev_raw).hexdigest()
    kev_filename = f"kev_{kev_checksum[:12]}.json"
    pending[kev_filename] = kev_raw
    manifest = {
        "kev": {"file": kev_filename, "source_url": kev_url, "sha256": kev_checksum, "retrieved_at": retrieved},
        "epss": {"files": files, "requested_cves": cves, "score_date": score_date,
                 "retrieved_at": files[-1]["retrieved_at"]},
        "notes": "Original provider responses. The fixed historical NVD cohort and later evidence dates must be interpreted separately.",
    }
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    for filename, raw in pending.items():
        path = destination / filename
        if path.exists() and path.read_bytes() != raw:
            raise ValueError("An existing evidence file has different bytes")
        path.write_bytes(raw)
    temporary = destination / "manifest.next.json"
    temporary.write_text(json.dumps(manifest, indent=2) + "\n")
    temporary.replace(destination / "manifest.json")
    result = {"kev_source_date": released, "kev_catalog_records": len(kev_records),
              "kev_cohort_matches": len(set(cves) & kev_records.keys()), "epss_score_date": returned_date,
              "epss_requested": len(cves), "epss_returned": len(epss)}
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", help="Pin EPSS scores to YYYY-MM-DD; otherwise use the latest published date")
    args = parser.parse_args()
    refresh(args.date)

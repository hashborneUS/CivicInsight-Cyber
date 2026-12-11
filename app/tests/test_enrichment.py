"""KEV and EPSS acceptance checks. Synthetic evidence stays in temporary test folders."""
import csv
import hashlib
from io import StringIO
import json

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.api import create_app
from backend.database import EnrichmentRun, EpssScore, KevEvidence, ROOT
from backend.enrichment import import_enrichment
from backend.ingest import import_snapshot
from test_application import engine, client

CVE = "CVE-2024-21732"
OTHER = "CVE-2023-32874"


def write_source(folder, filename, document, url):
    raw = json.dumps(document).encode()
    (folder / filename).write_bytes(raw)
    return {"file": filename, "source_url": url, "sha256": hashlib.sha256(raw).hexdigest(),
            "retrieved_at": "2026-11-25T01:00:00Z"}


def synthetic_bundle(folder, probability="0.25", percentile="0.9", score_date="2026-11-24", kev_ids=None):
    folder.mkdir(parents=True, exist_ok=True)
    kev_ids = [CVE] if kev_ids is None else kev_ids
    kev = {"catalogVersion": "synthetic-test", "dateReleased": "2026-11-24T17:00:00Z",
           "count": len(kev_ids), "vulnerabilities": [{"cveID": cve, "dateAdded": "2026-11-20",
            "dueDate": "2026-12-01", "vendorProject": "Synthetic test vendor", "product": "Temporary fixture",
            "vulnerabilityName": "Synthetic unit-test evidence", "requiredAction": "Test the displayed action.",
            "knownRansomwareCampaignUse": "Unknown", "notes": "Not demonstration data."} for cve in kev_ids]}
    epss = {"status": "OK", "total": 1, "offset": 0, "limit": 1000,
            "data": [{"cve": CVE, "epss": probability, "percentile": percentile, "date": score_date}]}
    manifest = {
        "kev": write_source(folder, "synthetic_kev.json", kev, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
        "epss": {"files": [write_source(folder, "synthetic_epss.json", epss, "https://api.first.org/data/v1/epss?cve=" + CVE)],
                 "requested_cves": [CVE, OTHER], "score_date": score_date, "retrieved_at": "2026-11-25T01:00:00Z"},
    }
    (folder / "manifest.json").write_text(json.dumps(manifest))
    return folder


def rewrite_source(folder, provider, change):
    manifest = json.loads((folder / "manifest.json").read_text())
    item = manifest["kev"] if provider == "kev" else manifest["epss"]["files"][0]
    document = json.loads((folder / item["file"]).read_text())
    change(document)
    item.update(write_source(folder, item["file"], document, item["source_url"]))
    (folder / "manifest.json").write_text(json.dumps(manifest))


def test_genuine_sources_join_without_changing_the_117_record_cohort(engine):
    import_snapshot(engine)
    imported = import_enrichment(engine)
    assert imported["kev"]["matched_records"] == 0
    assert imported["epss"]["matched_records"] == 117
    with TestClient(create_app(engine, seed=False)) as app:
        metadata = app.get("/api/v1/meta").json()
        assert metadata["iteration"] == 3 and metadata["total_records"] == 117
        assert metadata["enrichment"]["kev"]["source_records"] == 1795
        row = app.get("/api/v1/cves/" + CVE).json()
        assert row["kev_status"] == "not_listed"
        assert row["epss_probability"] == 0.00427
        assert row["epss_percentile"] == 0.37407
        assert row["epss_date"] == "2026-11-24"
        assert row["score"] == 6.1
        assert app.get("/api/v1/cves?kev=listed").json()["count"] == 0


def test_unloaded_catalog_remains_unknown_instead_of_unlisted(client):
    assert client.get("/api/v1/cves?kev=unknown").json()["count"] == 117
    assert client.get("/api/v1/cves?kev=not_listed").json()["count"] == 0
    row = client.get("/api/v1/cves/" + CVE).json()
    assert row["kev_status"] == "unknown"
    assert row["epss_probability"] is None and row["epss_percentile"] is None


def test_genuine_evidence_filter_export_includes_all_pages(engine):
    import_snapshot(engine)
    import_enrichment(engine)
    with TestClient(create_app(engine, seed=False)) as app:
        selection = {"kev": "not_listed", "min_epss": 0}
        page = app.get("/api/v1/cves", params={**selection, "limit": 25, "offset": 25}).json()
        chart = app.get("/api/v1/analytics/severity", params=selection).json()
        response = app.get("/api/v1/exports/cves.csv", params=selection)
        rows = list(csv.DictReader(StringIO(response.content.decode("utf-8-sig"))))
        assert len(page["items"]) == 25
        assert len(rows) == page["count"] == chart["total"] == 117
        assert all(row["kev_status"] == "not_listed" and row["epss_date"] == "2026-11-24" for row in rows)


def test_listed_record_keeps_its_dates_action_and_source(engine, tmp_path):
    import_snapshot(engine)
    import_enrichment(engine, synthetic_bundle(tmp_path / "isolated_evidence"))
    with TestClient(create_app(engine, seed=False)) as app:
        row = app.get("/api/v1/cves/" + CVE).json()
        assert row["kev_status"] == "listed" and row["kev_date_added"] == "2026-11-20"
        assert row["kev_evidence"]["required_action"] == "Test the displayed action."
        assert row["evidence_sources"]["kev"]["sha256"]
        assert row["epss_probability"] == 0.25 and row["epss_percentile"] == 0.9
        assert app.get("/api/v1/cves?kev=listed").json()["count"] == 1
        assert app.get("/api/v1/cves?kev=not_listed").json()["count"] == 116


def test_missing_score_and_real_zero_remain_distinct(engine, tmp_path):
    import_snapshot(engine)
    import_enrichment(engine, synthetic_bundle(tmp_path / "isolated_evidence", probability="0", percentile="0"))
    with TestClient(create_app(engine, seed=False)) as app:
        zero = app.get("/api/v1/cves/" + CVE).json()
        missing = app.get("/api/v1/cves/" + OTHER).json()
        assert zero["epss_probability"] == zero["epss_percentile"] == 0
        assert missing["epss_probability"] is None and missing["epss_percentile"] is None
        assert app.get("/api/v1/cves?min_epss=0").json()["count"] == 1


@pytest.mark.parametrize("params", [{"kev": "listed"}, {"min_epss": .2},
    {"q": "FlyCms", "severity": "MEDIUM", "year": 2024, "kev": "listed", "min_epss": .2},
    {"kev": "not_listed", "min_epss": .5}])
def test_new_filters_match_table_chart_and_complete_export(engine, tmp_path, params):
    import_snapshot(engine)
    import_enrichment(engine, synthetic_bundle(tmp_path / "isolated_evidence"))
    with TestClient(create_app(engine, seed=False)) as app:
        listing = app.get("/api/v1/cves", params={**params, "limit": 1}).json()
        chart = app.get("/api/v1/analytics/severity", params=params).json()
        response = app.get("/api/v1/exports/cves.csv", params=params)
        rows = list(csv.DictReader(StringIO(response.content.decode("utf-8-sig"))))
        assert listing["count"] == chart["total"] == len(rows)
        assert all(row["kev_filter"] == params.get("kev", "") for row in rows)
        assert all(row["epss_date"] == "2026-11-24" for row in rows)
        assert all(row["kev_source_sha256"] and row["epss_source_sha256"] for row in rows)
        if rows:
            assert rows[0]["epss_probability"] == "0.25" and rows[0]["epss_percentile"] == "0.9"


def test_same_sources_do_not_create_duplicate_evidence(engine, tmp_path):
    import_snapshot(engine)
    folder = synthetic_bundle(tmp_path / "isolated_evidence")
    import_enrichment(engine, folder)
    result = import_enrichment(engine, folder)
    assert result["kev"]["unchanged"] and result["epss"]["unchanged"]
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(EnrichmentRun)) == 2
        assert session.scalar(select(func.count()).select_from(KevEvidence)) == 1
        assert session.scalar(select(func.count()).select_from(EpssScore)) == 1


@pytest.mark.parametrize("value", ["-0.01", "1.01", "NaN", "Infinity", True, "invalid"])
def test_invalid_probabilities_leave_the_previous_sources_intact(engine, tmp_path, value):
    import_snapshot(engine)
    folder = synthetic_bundle(tmp_path / "isolated_evidence")
    import_enrichment(engine, folder)
    rewrite_source(folder, "epss", lambda document: document["data"][0].update(epss=value))
    with pytest.raises(ValueError): import_enrichment(engine, folder)
    with Session(engine) as session:
        assert session.get(EpssScore, CVE).probability == .25
        assert session.scalar(select(func.count()).select_from(EnrichmentRun)) == 2


def test_source_hash_change_is_detected_before_import(engine, tmp_path):
    import_snapshot(engine)
    folder = synthetic_bundle(tmp_path / "isolated_evidence")
    (folder / "synthetic_kev.json").write_text('{}')
    with pytest.raises(ValueError, match="hash"): import_enrichment(engine, folder)
    with Session(engine) as session: assert session.scalar(select(func.count()).select_from(EnrichmentRun)) == 0


@pytest.mark.parametrize("problem", ["count", "duplicate", "empty", "date"])
def test_malformed_catalog_cannot_become_a_negative_finding(engine, tmp_path, problem):
    import_snapshot(engine)
    folder = synthetic_bundle(tmp_path / "isolated_evidence")
    def damage(document):
        if problem == "count": document["count"] = 99
        elif problem == "duplicate":
            document["vulnerabilities"].append(document["vulnerabilities"][0].copy()); document["count"] = 2
        elif problem == "empty": document.update(count=0, vulnerabilities=[])
        else: document["vulnerabilities"][0]["dateAdded"] = "2026-99-99"
    rewrite_source(folder, "kev", damage)
    with pytest.raises(ValueError): import_enrichment(engine, folder)


def test_stale_second_provider_rolls_back_the_first_provider_update(engine, tmp_path):
    import_snapshot(engine)
    folder = synthetic_bundle(tmp_path / "isolated_evidence")
    import_enrichment(engine, folder)
    rewrite_source(folder, "kev", lambda document: document.update(dateReleased="2026-11-25T00:00:00Z"))
    rewrite_source(folder, "epss", lambda document: document["data"][0].update(date="2026-11-23"))
    manifest = json.loads((folder / "manifest.json").read_text()); manifest["epss"]["score_date"] = "2026-11-23"
    (folder / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="older epss"): import_enrichment(engine, folder)
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(EnrichmentRun)) == 2
        assert session.scalar(select(EnrichmentRun.source_date).where(EnrichmentRun.provider == "kev")) == "2026-11-24T17:00:00Z"


def test_new_catalog_can_remove_an_old_listing(engine, tmp_path):
    import_snapshot(engine)
    folder = synthetic_bundle(tmp_path / "isolated_evidence")
    import_enrichment(engine, folder)
    def replace_listing(document):
        document["dateReleased"] = "2026-11-25T00:00:00Z"
        document["vulnerabilities"][0]["cveID"] = "CVE-2024-99999"
    rewrite_source(folder, "kev", replace_listing)
    import_enrichment(engine, folder)
    with TestClient(create_app(engine, seed=False)) as app:
        assert app.get("/api/v1/cves/" + CVE).json()["kev_status"] == "not_listed"


@pytest.mark.parametrize("params,status", [({"kev": "invalid"}, 400), ({"min_epss": -1}, 422),
    ({"min_epss": 1.01}, 422), ({"min_epss": "NaN"}, 422), ({"min_epss": "Infinity"}, 422)])
def test_new_filter_validation_is_consistent(client, params, status):
    for endpoint in ("/api/v1/cves", "/api/v1/analytics/severity", "/api/v1/exports/cves.csv"):
        assert client.get(endpoint, params=params).status_code == status


def test_source_paths_cannot_leave_the_evidence_folder(engine, tmp_path):
    import_snapshot(engine)
    folder = synthetic_bundle(tmp_path / "isolated_evidence")
    manifest = json.loads((folder / "manifest.json").read_text()); manifest["kev"]["file"] = "../outside.json"
    (folder / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="filenames"): import_enrichment(engine, folder)

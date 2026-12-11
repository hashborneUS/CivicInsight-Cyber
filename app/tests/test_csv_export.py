"""Iteration 2 export acceptance checks against real data and isolated edge cases."""
import csv
from datetime import datetime
from io import StringIO

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session

from backend.api import create_app
from backend.database import Vulnerability
from backend.ingest import import_snapshot
from test_application import client, engine, fixture_record, save_fixture


def csv_rows(response):
    assert response.status_code == 200
    return list(csv.DictReader(StringIO(response.content.decode("utf-8-sig"))))


def test_export_all_matches_includes_records_beyond_the_visible_page(client):
    first_page = client.get("/api/v1/cves").json()
    response = client.get("/api/v1/exports/cves.csv")
    exported = csv_rows(response)
    assert len(first_page["items"]) == 25
    assert len(exported) == first_page["count"] == 117
    assert len({row["cve_id"] for row in exported}) == 117
    assert [row["cve_id"] for row in exported[:25]] == [row["cve_id"] for row in first_page["items"]]
    assert response.headers["x-record-count"] == "117"
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"].startswith('attachment; filename="civicinsight-cves-')
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("params", [
    {"severity": "critical"},
    {"q": "FlyCms", "severity": "MEDIUM", "year": 2024},
    {"q": "cve-2024-21732"},
])
def test_export_uses_the_same_filters_as_the_table_and_chart(client, params):
    listing = client.get("/api/v1/cves", params={**params, "limit": 100}).json()
    chart = client.get("/api/v1/analytics/severity", params=params).json()
    exported = csv_rows(client.get("/api/v1/exports/cves.csv", params=params))
    assert len(exported) == listing["count"] == chart["total"]
    assert [row["cve_id"] for row in exported] == [row["cve_id"] for row in listing["items"]]
    assert all(row["keyword_filter"] == params.get("q", "") for row in exported)
    assert all(row["severity_filter"] == params.get("severity", "").upper() for row in exported)
    assert all(row["publication_year_filter"] == str(params.get("year", "")) for row in exported)


def test_export_preserves_scoring_and_latest_import_evidence(client):
    response = client.get("/api/v1/exports/cves.csv", params={"q": "CVE-2024-21732"})
    row, = csv_rows(response)
    metadata = client.get("/api/v1/meta").json()
    assert row["score"] == "6.1"
    assert row["cvss_version"] == "3.1"
    assert row["metric_source"] == "nvd@nist.gov"
    assert row["nvd_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2024-21732"
    assert row["latest_import_sha256"] == metadata["last_import"]["source_sha256"]
    assert response.headers["x-latest-import-sha256"] == row["latest_import_sha256"]
    assert row["latest_import_source"] == metadata["last_import"]["source_url"]
    assert row["latest_imported_at_utc"] == metadata["last_import"]["imported_at"]
    assert datetime.fromisoformat(row["exported_at_utc"]).tzinfo is not None


def test_empty_export_contains_the_schema_and_no_invented_rows(client):
    response = client.get("/api/v1/exports/cves.csv", params={"severity": "UNKNOWN"})
    reader = csv.DictReader(StringIO(response.content.decode("utf-8-sig")))
    assert response.status_code == 200
    assert "cve_id" in reader.fieldnames
    assert "latest_import_sha256" in reader.fieldnames
    assert list(reader) == []
    assert response.headers["x-record-count"] == "0"


@pytest.mark.parametrize("params,status", [
    ({"q": "CVE-invalid"}, 400),
    ({"severity": "INVALID"}, 400),
    ({"year": 100}, 422),
    ({"q": "a" * 121}, 422),
])
def test_export_rejects_invalid_filter_input(client, params, status):
    assert client.get("/api/v1/exports/cves.csv", params=params).status_code == status


@pytest.mark.parametrize("description", [
    '=HYPERLINK("https://example.org","read")',
    "+1+2", "-1+2", "@SUM(1,2)", "  =1+2", "\t=1+2", "\r\n=1+2", "＝1+2",
])
def test_formula_like_export_text_receives_a_tab_prefix_without_changing_the_api(client, engine, description):
    with Session(engine) as session:
        session.get(Vulnerability, "CVE-2024-21732").description = description
        session.commit()
    response = client.get("/api/v1/exports/cves.csv", params={"q": "CVE-2024-21732"})
    row, = csv_rows(response)
    assert row["description"] == "\t" + description
    assert client.get("/api/v1/cves/CVE-2024-21732").json()["description"] == description


def test_quotes_commas_unicode_and_newlines_round_trip_as_one_cell(client, engine):
    description = 'Advisory, with "quotes"\nand a café reference'
    with Session(engine) as session:
        session.get(Vulnerability, "CVE-2024-21732").description = description
        session.commit()
    row, = csv_rows(client.get("/api/v1/exports/cves.csv", params={"q": "CVE-2024-21732"}))
    assert row["description"] == description


def test_export_keeps_a_missing_score_blank(engine, tmp_path):
    record = fixture_record()
    record["metrics"] = {}
    import_snapshot(engine, save_fixture(tmp_path, [record]))
    with TestClient(create_app(engine, seed=False)) as client:
        row, = csv_rows(client.get("/api/v1/exports/cves.csv"))
        assert row["severity"] == "UNKNOWN"
        assert row["score"] == row["cvss_version"] == row["metric_source"] == ""

"""Acceptance and edge-case tests. Synthetic fixtures never enter the demo data."""
import copy
import json
import os
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from backend.api import create_app
from backend.database import Base, CVSSMetric, IngestionRun, Vulnerability, ROOT
from backend.ingest import import_snapshot, normalize, severity_for_score


@pytest.fixture
def engine(tmp_path):
    url = os.getenv("TEST_DATABASE_URL")
    if url:
        assert url.rstrip('/').endswith('/civicinsight_test'), "Use only the dedicated civicinsight_test database"
        db = create_engine(url)
        Base.metadata.drop_all(db)
    else:
        db = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(db)
    yield db
    Base.metadata.drop_all(db)
    db.dispose()


@pytest.fixture
def client(engine):
    import_snapshot(engine)
    with TestClient(create_app(engine, seed=False)) as c:
        yield c


def fixture_record():
    document = json.loads((ROOT / 'data/nvd_snapshot.json').read_text())
    return copy.deepcopy(document['vulnerabilities'][0]['cve'])


def save_fixture(tmp_path, records):
    path = tmp_path / 'synthetic_fixture.json'
    path.write_text(json.dumps({'vulnerabilities': [{'cve': r} for r in records]}))
    return path


def test_us01_exact_search(client):
    result = client.get('/api/v1/cves?q=cve-2024-21732').json()
    assert result['count'] == 1
    assert result['items'][0]['cve_id'] == 'CVE-2024-21732'


def test_us01_keyword_search(client):
    result = client.get('/api/v1/cves', params={'q': 'FlyCms'}).json()
    assert result['count'] >= 1
    assert all('flycms' in row['description'].lower() for row in result['items'])


def test_us02_detail_preserves_source(client):
    response = client.get('/api/v1/cves/CVE-2024-21732')
    assert response.status_code == 200
    data = response.json()
    assert data['score'] == 6.1 and data['cvss_version'] == '3.1'
    assert data['metric_source'] == 'nvd@nist.gov'
    assert data['vector'].startswith('CVSS:3.1/')
    assert data['published'].startswith('2024-01-01')
    assert data['nvd_url'].endswith('CVE-2024-21732')


def test_us03_severity_filter(client):
    result = client.get('/api/v1/cves?severity=CRITICAL&limit=100').json()
    assert result['count'] == 14
    assert all(row['severity'] == 'CRITICAL' and row['score'] >= 9 for row in result['items'])


def test_us03_combined_filters(client):
    result = client.get('/api/v1/cves?q=FlyCms&severity=MEDIUM&year=2024').json()
    assert result['count'] >= 1
    assert all(row['severity'] == 'MEDIUM' and row['published_year'] == 2024 for row in result['items'])


def test_us04_chart_matches_all_pages(client):
    listing = client.get('/api/v1/cves?limit=1').json()
    chart = client.get('/api/v1/analytics/severity').json()
    assert len(listing['items']) == 1
    assert listing['count'] == chart['total'] == sum(r['count'] for r in chart['distribution']) == 117
    assert {r['severity']: r['count'] for r in chart['distribution']} == {'CRITICAL':14,'HIGH':51,'MEDIUM':48,'LOW':4,'NONE':0,'UNKNOWN':0}


def test_us04_chart_respects_filter(client):
    for params in ({'severity': 'HIGH'}, {'q': 'FlyCms'}, {'year': 2023}, {'severity': 'UNKNOWN'}):
        listing = client.get('/api/v1/cves', params=params).json()
        chart = client.get('/api/v1/analytics/severity', params=params).json()
        assert listing['count'] == chart['total'] == sum(r['count'] for r in chart['distribution'])


def test_us05_reimport_is_idempotent(engine):
    first, second = import_snapshot(engine), import_snapshot(engine)
    assert first['inserted'] == 117 and first['rejected'] == 2
    assert second['inserted'] == 0 and second['updated'] == 0 and second['unchanged'] == 117
    with Session(engine) as session:
        assert session.scalar(select(func.count()).select_from(Vulnerability)) == 117
        assert session.scalar(select(func.count()).select_from(IngestionRun)) == 2


def test_rejected_records_are_excluded(client):
    assert client.get('/api/v1/cves/CVE-2023-48721').status_code == 404
    assert client.get('/api/v1/meta').json()['last_import']['rejected'] == 2


def test_missing_metrics_remain_unknown(engine, tmp_path):
    record = fixture_record(); record['metrics'] = {}
    import_snapshot(engine, save_fixture(tmp_path, [record]))
    with TestClient(create_app(engine, seed=False)) as c:
        result = c.get('/api/v1/cves?severity=UNKNOWN').json()
        assert result['count'] == 1
        assert result['items'][0]['score'] is None
        assert result['items'][0]['cvss_version'] is None


def test_metric_choice_keeps_all_sources(engine, tmp_path):
    record = fixture_record()
    record['metrics']['cvssMetricV31'].append({'source':'vendor.example','type':'Secondary','cvssData':{'version':'3.1','baseScore':9.8,'vectorString':'CVSS:3.1/example'}})
    import_snapshot(engine, save_fixture(tmp_path,[record]))
    with Session(engine) as session:
        row=session.get(Vulnerability,record['id'])
        assert row.score == 6.1
        assert any(m.source=='vendor.example' for m in row.metrics)


def test_newer_update_replaces_metric_without_duplicates(engine,tmp_path):
    record=fixture_record(); path=save_fixture(tmp_path,[record]); import_snapshot(engine,path)
    record['lastModified']='2026-10-26T12:00:00.000'
    record['metrics']['cvssMetricV31'][0]['cvssData']['baseScore']=9.1
    result=import_snapshot(engine,save_fixture(tmp_path,[record]))
    assert result['updated']==1
    with Session(engine) as session:
        assert session.get(Vulnerability,record['id']).severity=='CRITICAL'
        assert session.scalar(select(func.count()).select_from(Vulnerability))==1


def test_stale_update_does_not_overwrite(engine,tmp_path):
    record=fixture_record(); import_snapshot(engine,save_fixture(tmp_path,[record]))
    record['lastModified']='2020-01-01T00:00:00'
    record['description']='stale'
    result=import_snapshot(engine,save_fixture(tmp_path,[record]))
    assert result['unchanged']==1
    with Session(engine) as session: assert session.get(Vulnerability,record['id']).modified.startswith('2026')


def test_invalid_import_is_atomic(engine,tmp_path):
    valid=fixture_record(); invalid=fixture_record(); invalid['id']='invalid'
    with pytest.raises(ValueError): import_snapshot(engine,save_fixture(tmp_path,[valid,invalid]))
    with Session(engine) as session: assert session.scalar(select(func.count()).select_from(Vulnerability))==0


def test_reference_links_are_deduplicated_and_validated():
    record=fixture_record()
    record['references']=[{'url':'https://example.org/advisory'},{'url':'https://example.org/advisory'},
                          {'url':'javascript:alert(1)'},{'url':'https://user:password@example.org/secret'}]
    values,_=normalize(record)
    assert values['references_json']==['https://example.org/advisory']


@pytest.mark.parametrize('url,status',[
 ('/api/v1/cves/not-a-cve',400),('/api/v1/cves/CVE-2099-99999999',404),
 ('/api/v1/cves?severity=INVALID',400),('/api/v1/cves?q=CVE-invalid',400),
 ('/api/v1/cves?limit=0',422),('/api/v1/cves?limit=101',422),
 ('/api/v1/cves?offset=-1',422),('/api/v1/cves?year=100',422)])
def test_api_rejects_invalid_inputs(client,url,status):
    assert client.get(url).status_code==status


@pytest.mark.parametrize('query',["' OR 1=1 --",'%','_'])
def test_search_treats_sql_and_wildcards_as_literals(client,query):
    response=client.get('/api/v1/cves',params={'q':query})
    assert response.status_code==200
    for item in response.json()['items']:
        assert query.lower() in item['description'].lower() or query.lower() in item['cve_id'].lower()


def test_pagination_no_overlap(client):
    first=client.get('/api/v1/cves?limit=10').json()
    second=client.get('/api/v1/cves?limit=10&offset=10').json()
    assert len(first['items'])==len(second['items'])==10
    assert not {r['cve_id'] for r in first['items']} & {r['cve_id'] for r in second['items']}


def test_publication_year_differs_from_identifier(client):
    items=client.get('/api/v1/cves?year=2024&limit=100').json()['items']
    assert any(row['cve_id'].startswith('CVE-2023-') for row in items)


def test_static_ui_and_security_headers(client):
    response=client.get('/')
    assert response.status_code==200 and '<title>CivicInsight Cyber</title>' in response.text
    assert response.headers['x-content-type-options']=='nosniff'
    assert client.get('/assets/app.js').status_code==200


@pytest.mark.parametrize('score,label',[(0,'NONE'),(.1,'LOW'),(3.9,'LOW'),(4,'MEDIUM'),(6.9,'MEDIUM'),(7,'HIGH'),(8.9,'HIGH'),(9,'CRITICAL'),(10,'CRITICAL'),(None,'UNKNOWN')])
def test_severity_boundaries(score,label):
    assert severity_for_score(score)==label

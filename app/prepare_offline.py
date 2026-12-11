"""Rebuild the portable HTML viewer from the real imported snapshot."""
from datetime import datetime,timezone
import json
from pathlib import Path
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from backend.api import create_app,serialize
from backend.database import get_engine,Vulnerability
from backend.ingest import import_snapshot,SOURCE_URL
from backend.enrichment import EvidenceContext

root=Path(__file__).resolve().parent
engine=get_engine()
import_snapshot(engine)
with TestClient(create_app(engine)) as client:
    meta=client.get('/api/v1/meta').json()
with Session(engine) as session:
    rows=session.scalars(select(Vulnerability).order_by(Vulnerability.score.desc().nulls_last(),Vulnerability.cve_id)).all()
    evidence=EvidenceContext(session,[row.cve_id for row in rows])
    items=[serialize(row,True,evidence) for row in rows]
data={'meta':meta,'items':items}
(root/'frontend/offline-data.json').write_text(json.dumps(data))
embedded=json.dumps(data,ensure_ascii=True).replace('<','\\u003c').replace('&','\\u0026')
js=(root/'frontend/dist/assets/app.js').read_text().replace('</script','<\\/script')
css=(root/'frontend/styles.css').read_text()
html='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CivicInsight Cyber Offline Demonstration</title><style>'+css+'</style></head><body><div id="root"></div><script>window.CIVIC_OFFLINE_DATA='+embedded+';</script><script type="module">'+js+'</script></body></html>'
(root/'offline_demo.html').write_text(html)
manifest={'source':'NIST National Vulnerability Database API 2.0','source_url':SOURCE_URL,
          'published_start_utc':'2024-01-01T00:00:00.000','published_end_utc':'2024-01-02T23:59:59.999',
          'retrieved_date_utc':'2026-10-26','api_response_timestamp':json.loads((root/'data/nvd_snapshot.json').read_text())['timestamp'],
          'sha256':meta['last_import']['source_sha256'],'raw_records':119,'rejected_excluded':2,'usable_records':117,
          'scope':'Historical two-day cohort, not a current threat feed or representative population sample',
          'attribution':'This product uses data from the NVD API but is not endorsed or certified by the NVD.'}
(root/'data/source_manifest.json').write_text(json.dumps(manifest,indent=2))
print('Portable viewer and provenance manifest rebuilt from',len(items),'real CVEs.')

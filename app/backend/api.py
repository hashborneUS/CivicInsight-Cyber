"""Read-only HTTP API for the local vulnerability and evidence explorer."""
from contextlib import asynccontextmanager
import re

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session

from .database import Base, EnrichmentRun, EpssScore, IngestionRun, KevEvidence, Vulnerability, ROOT, get_engine
from .ingest import CVE_PATTERN, SEVERITIES, import_snapshot
from .csv_export import build_csv
from .enrichment import EvidenceContext, SOURCE_DIR, import_enrichment, snapshot_metadata


def serialize(row, detail=False, evidence=None):
    result = {key: getattr(row, key) for key in ("cve_id", "description", "published", "modified", "published_year", "status", "severity", "score", "cvss_version", "metric_source", "vector")}
    result["nvd_url"] = f"https://nvd.nist.gov/vuln/detail/{row.cve_id}"
    if detail:
        result["references"] = row.references_json
        result["metrics"] = [{"version": m.version, "source": m.source, "type": m.metric_type, "data": m.payload.get("cvssData", {})} for m in row.metrics]
    if evidence is not None:
        result.update(evidence.for_cve(row.cve_id, detail))
    return result


def filtered_query(q, severity, year, kev="", min_epss=None):
    query = select(Vulnerability)
    q = q.strip()
    if q.upper().startswith("CVE-") and not CVE_PATTERN.fullmatch(q.upper()):
        raise HTTPException(400, "Use a full CVE identifier, such as CVE-2024-21732, or a keyword.")
    if q:
        query = query.where(or_(Vulnerability.cve_id.icontains(q, autoescape=True), Vulnerability.description.icontains(q, autoescape=True)))
    if severity:
        severity = severity.upper()
        if severity not in SEVERITIES:
            raise HTTPException(400, "Unknown severity filter")
        query = query.where(Vulnerability.severity == severity)
    if year is not None:
        query = query.where(Vulnerability.published_year == year)
    if kev:
        if kev not in ("listed", "not_listed", "unknown"):
            raise HTTPException(400, "Unknown KEV filter")
        last_kev = select(EnrichmentRun.id).where(EnrichmentRun.provider == "kev").order_by(EnrichmentRun.id.desc()).limit(1).scalar_subquery()
        listed = exists(select(KevEvidence.cve_id).where(KevEvidence.cve_id == Vulnerability.cve_id, KevEvidence.run_id == last_kev))
        complete = exists(select(EnrichmentRun.id).where(EnrichmentRun.id == last_kev, EnrichmentRun.coverage == "full_catalog"))
        if kev == "listed":
            query = query.where(listed)
        elif kev == "not_listed":
            query = query.where(complete, ~listed)
        else:
            query = query.where(~complete, ~listed)
    if min_epss is not None:
        last_epss = select(EnrichmentRun.id).where(EnrichmentRun.provider == "epss").order_by(EnrichmentRun.id.desc()).limit(1).scalar_subquery()
        query = query.where(exists(select(EpssScore.cve_id).where(
            EpssScore.cve_id == Vulnerability.cve_id, EpssScore.run_id == last_epss,
            EpssScore.probability >= min_epss)))
    return query


def create_app(engine=None, seed=True):
    db = engine or get_engine()

    @asynccontextmanager
    async def lifespan(app):
        Base.metadata.create_all(db)
        with Session(db) as session:
            empty = session.scalar(select(func.count()).select_from(Vulnerability)) == 0
        if empty and seed:
            import_snapshot(db)
        if seed and (SOURCE_DIR / "manifest.json").is_file():
            import_enrichment(db)
        yield

    app = FastAPI(title="CivicInsight Cyber", version="1.2.0", lifespan=lifespan)
    app.state.engine = db

    @app.get("/api/v1/cves")
    def list_cves(q: str = Query("", max_length=120), severity: str = "", year: int | None = Query(None, ge=1999, le=2100), limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0), kev: str = "", min_epss: float | None = Query(None, ge=0, le=1, allow_inf_nan=False)):
        query = filtered_query(q, severity, year, kev, min_epss)
        with Session(db) as session:
            count = session.scalar(select(func.count()).select_from(query.subquery()))
            records = session.scalars(query.order_by(Vulnerability.score.desc().nulls_last(), Vulnerability.cve_id).offset(offset).limit(limit)).all()
            evidence = EvidenceContext(session, [row.cve_id for row in records])
            return {"count": count, "limit": limit, "offset": offset, "items": [serialize(r, evidence=evidence) for r in records]}

    @app.get("/api/v1/cves/{cve_id}")
    def cve_detail(cve_id: str):
        cve_id = cve_id.upper()
        if not CVE_PATTERN.fullmatch(cve_id):
            raise HTTPException(400, "Invalid CVE identifier")
        with Session(db) as session:
            row = session.get(Vulnerability, cve_id)
            if row is None:
                raise HTTPException(404, "CVE not present in this bounded snapshot")
            return serialize(row, detail=True, evidence=EvidenceContext(session, [row.cve_id]))

    @app.get("/api/v1/exports/cves.csv")
    def export_cves(q: str = Query("", max_length=120), severity: str = "", year: int | None = Query(None, ge=1999, le=2100), kev: str = "", min_epss: float | None = Query(None, ge=0, le=1, allow_inf_nan=False)):
        query = filtered_query(q, severity, year, kev, min_epss)
        with Session(db) as session:
            export = build_csv(session, query, q, severity, year, kev, min_epss)
        filename = f"civicinsight-cves-{export.exported_at[:10]}.csv"
        return Response(export.content, media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Record-Count": str(export.record_count),
            "X-Latest-Import-SHA256": export.source_sha256,
            "X-Exported-At": export.exported_at,
            "Cache-Control": "no-store",
        })

    @app.get("/api/v1/analytics/severity")
    def severity_distribution(q: str = Query("", max_length=120), severity: str = "", year: int | None = Query(None, ge=1999, le=2100), kev: str = "", min_epss: float | None = Query(None, ge=0, le=1, allow_inf_nan=False)):
        query = filtered_query(q, severity, year, kev, min_epss).subquery()
        with Session(db) as session:
            rows = dict(session.execute(select(query.c.severity, func.count()).group_by(query.c.severity)).all())
        distribution = [{"severity": s, "count": rows.get(s, 0)} for s in SEVERITIES]
        return {"total": sum(r["count"] for r in distribution), "distribution": distribution,
                "scope": "All matching records, including records outside the current table page"}

    @app.get("/api/v1/meta")
    def metadata():
        with Session(db) as session:
            last = session.scalars(select(IngestionRun).order_by(IngestionRun.id.desc()).limit(1)).first()
            total = session.scalar(select(func.count()).select_from(Vulnerability))
            years = session.scalars(select(Vulnerability.published_year).distinct().order_by(Vulnerability.published_year.desc())).all()
            run = {key: getattr(last, key) for key in ("imported_at", "source_url", "source_sha256", "raw_records", "inserted", "updated", "unchanged", "rejected")} if last else None
            enrichment = snapshot_metadata(session)
        return {"title": "CivicInsight Cyber", "iteration": 3, "database": db.dialect.name, "total_records": total,
                "published_years": years, "dataset_window": "Published January 1–2, 2024 (UTC)",
                "retrieval_date": "2026-10-26", "last_import": run, "enrichment": enrichment,
                "metric_policy": "CVSS 3.1 preferred, then 3.0, then 4.0; primary NVD preferred within each version. Unsupported or missing scores remain UNKNOWN.",
                "limitations": "Historical NVD cohort with separately dated KEV and EPSS evidence. No asset scanning or organization-specific exposure assessment."}

    static = ROOT / "frontend/dist"
    if static.is_dir():
        app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        def index():
            return FileResponse(static / "index.html")

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    return app

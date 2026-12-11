"""Database models shared by the PostgreSQL and portable SQLite modes."""
from pathlib import Path
import os

from sqlalchemy import Float, ForeignKey, Integer, JSON, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

ROOT = Path(__file__).resolve().parents[1]


class Base(DeclarativeBase):
    pass


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    cve_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    description: Mapped[str] = mapped_column(Text)
    published: Mapped[str] = mapped_column(String(40))
    modified: Mapped[str] = mapped_column(String(40))
    published_year: Mapped[int] = mapped_column(Integer, index=True)
    status: Mapped[str] = mapped_column(String(50))
    severity: Mapped[str] = mapped_column(String(15), index=True)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(10), nullable=True)
    metric_source: Mapped[str | None] = mapped_column(String(160), nullable=True)
    vector: Mapped[str | None] = mapped_column(String(250), nullable=True)
    references_json: Mapped[list] = mapped_column(JSON)
    metrics: Mapped[list["CVSSMetric"]] = relationship(cascade="all, delete-orphan")


class CVSSMetric(Base):
    __tablename__ = "cvss_metrics"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"), index=True)
    version: Mapped[str] = mapped_column(String(10))
    source: Mapped[str] = mapped_column(String(160))
    metric_type: Mapped[str] = mapped_column(String(30))
    payload: Mapped[dict] = mapped_column(JSON)


class IngestionRun(Base):
    __tablename__ = "ingestion_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    imported_at: Mapped[str] = mapped_column(String(40))
    source_url: Mapped[str] = mapped_column(Text)
    source_sha256: Mapped[str] = mapped_column(String(64))
    raw_records: Mapped[int] = mapped_column(Integer)
    inserted: Mapped[int] = mapped_column(Integer)
    updated: Mapped[int] = mapped_column(Integer)
    unchanged: Mapped[int] = mapped_column(Integer)
    rejected: Mapped[int] = mapped_column(Integer)


class EnrichmentRun(Base):
    __tablename__ = "enrichment_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(10), index=True)
    source_date: Mapped[str] = mapped_column(String(40))
    retrieved_at: Mapped[str] = mapped_column(String(40))
    imported_at: Mapped[str] = mapped_column(String(40))
    source_url: Mapped[str] = mapped_column(Text)
    source_sha256: Mapped[str] = mapped_column(String(64))
    source_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    source_records: Mapped[int] = mapped_column(Integer)
    matched_records: Mapped[int] = mapped_column(Integer)
    coverage: Mapped[str] = mapped_column(String(30))


class KevEvidence(Base):
    __tablename__ = "kev_evidence"
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("enrichment_runs.id"), index=True)
    date_added: Mapped[str] = mapped_column(String(10))
    vendor: Mapped[str] = mapped_column(Text)
    product: Mapped[str] = mapped_column(Text)
    vulnerability_name: Mapped[str] = mapped_column(Text)
    required_action: Mapped[str] = mapped_column(Text)
    due_date: Mapped[str] = mapped_column(String(10))
    ransomware_use: Mapped[str] = mapped_column(String(30))
    notes: Mapped[str] = mapped_column(Text)


class EpssScore(Base):
    __tablename__ = "epss_scores"
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("enrichment_runs.id"), index=True)
    probability: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)
    score_date: Mapped[str] = mapped_column(String(10))


def get_engine(url=None):
    url = url or os.getenv("DATABASE_URL") or f"sqlite:///{ROOT / 'data' / 'civicinsight.db'}"
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    options = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        options["connect_args"] = {"check_same_thread": False}
    return create_engine(url, **options)

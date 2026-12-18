"""
models.py
Modelos SQLAlchemy compartilhados pelo scope_manager e state_store do SkyesHunter.
"""
from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

Base = declarative_base()


class Program(Base):
    __tablename__ = "programs"

    id = Column(Integer, primary_key=True)
    platform = Column(String, nullable=False)  # 'hackerone' | 'bugcrowd'
    handle = Column(String, nullable=False, unique=True)
    name = Column(String)
    bounty_max = Column(Float, default=0.0)
    rate_limit_rps = Column(Float, default=1.0)
    aggressive_allowed = Column(Boolean, default=False)
    waf_detected = Column(Boolean, default=False)
    last_synced = Column(DateTime)

    scope_entries = relationship("ScopeEntry", back_populates="program", cascade="all, delete-orphan")
    assets = relationship("Asset", back_populates="program", cascade="all, delete-orphan")
    scan_runs = relationship("ScanRun", back_populates="program", cascade="all, delete-orphan")


class ScopeEntry(Base):
    __tablename__ = "scope_entries"

    id = Column(Integer, primary_key=True)
    program_id = Column(Integer, ForeignKey("programs.id"), nullable=False)
    asset_identifier = Column(String, nullable=False)  # domínio, wildcard, app, API
    asset_type = Column(String)  # 'url' | 'wildcard' | 'api' | 'mobile' | 'other'
    eligibility = Column(String, default="eligible")  # 'eligible' | 'ineligible'
    instruction = Column(Text)  # texto bruto de restrição da plataforma
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    program = relationship("Program", back_populates="scope_entries")

    __table_args__ = (UniqueConstraint("program_id", "asset_identifier", name="uq_scope_entry"),)


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True)
    program_id = Column(Integer, ForeignKey("programs.id"), nullable=False)
    host = Column(String, nullable=False)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    status = Column(String, default="active")  # 'active' | 'dead'
    source_module = Column(String)

    program = relationship("Program", back_populates="assets")
    findings = relationship("Finding", back_populates="asset", cascade="all, delete-orphan")

    __table_args__ = (UniqueConstraint("program_id", "host", name="uq_asset_host"),)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    module = Column(String)  # 'vuln_scanner' | 'js_harvester' | ...
    fingerprint = Column(String, nullable=False, unique=True)  # hash(host+tipo+evidência)
    severity = Column(String, default="info")
    evidence = Column(Text)
    status = Column(String, default="new")  # new|triaged|reported|dup|false_positive
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)

    asset = relationship("Asset", back_populates="findings")


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id = Column(Integer, primary_key=True)
    program_id = Column(Integer, ForeignKey("programs.id"), nullable=False)
    started_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime)
    mode = Column(String, default="standard")  # 'standard' | 'aggressive'
    state = Column(String, default="idle")  # idle|scope_sync|recon|harvest|scan|done|error

    program = relationship("Program", back_populates="scan_runs")


def get_engine(db_url: str = "sqlite:///skyeshunter.db"):
    return create_engine(db_url, future=True)


def get_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def init_db(db_url: str = "sqlite:///skyeshunter.db"):
    engine = get_engine(db_url)
    Base.metadata.create_all(engine)
    return engine, get_session_factory(engine)

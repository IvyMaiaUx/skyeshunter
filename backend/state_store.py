"""
state_store.py
Camada de persistência, deduplicação e diff do SkyesHunter.

Todos os módulos (recon_engine, archive_harvester, js_harvester, vuln_scanner)
escrevem seus resultados aqui em vez de imprimir/retornar bruto. Isso dá de graça:
  - deduplicação entre módulos (fingerprint único por finding)
  - detecção de "isso é novo desde ontem" (first_seen em Asset)
  - histórico de execuções (ScanRun)
"""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime

from sqlalchemy.orm import Session

from models import Asset, Finding, Program, ScanRun

logger = logging.getLogger("skyeshunter.state")


def make_fingerprint(host: str, module: str, evidence: str) -> str:
    raw = f"{host.lower()}|{module.lower()}|{evidence.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class StateStore:
    def __init__(self, session: Session):
        self.session = session

    # ---------- Assets ----------

    def upsert_asset(self, program_id: int, host: str, source_module: str) -> tuple[Asset, bool]:
        """Retorna (asset, is_new). is_new=True dispara notificação no caller."""
        asset = self.session.query(Asset).filter_by(program_id=program_id, host=host).one_or_none()
        now = datetime.utcnow()
        is_new = False

        if asset is None:
            asset = Asset(
                program_id=program_id,
                host=host,
                first_seen=now,
                last_seen=now,
                status="active",
                source_module=source_module,
            )
            self.session.add(asset)
            self.session.flush()
            is_new = True
            logger.info("Novo alvo detectado: %s (programa %s)", host, program_id)
        else:
            asset.last_seen = now
            asset.status = "active"

        return asset, is_new

    def mark_dead_assets(self, program_id: int, seen_hosts: set[str]) -> int:
        """Marca como 'dead' ativos que não apareceram nesta rodada de recon."""
        assets = self.session.query(Asset).filter_by(program_id=program_id, status="active").all()
        count = 0
        for asset in assets:
            if asset.host not in seen_hosts:
                asset.status = "dead"
                count += 1
        return count

    # ---------- Findings ----------

    def upsert_finding(
        self, asset: Asset, module: str, evidence: str, severity: str = "info"
    ) -> tuple[Finding, bool]:
        """Retorna (finding, is_new). Dedup automática via fingerprint único."""
        fingerprint = make_fingerprint(asset.host, module, evidence)
        finding = self.session.query(Finding).filter_by(fingerprint=fingerprint).one_or_none()
        now = datetime.utcnow()
        is_new = False

        if finding is None:
            finding = Finding(
                asset_id=asset.id,
                module=module,
                fingerprint=fingerprint,
                severity=severity,
                evidence=evidence,
                status="new",
                first_seen=now,
                last_seen=now,
            )
            self.session.add(finding)
            is_new = True
            logger.info("Novo achado [%s] em %s: %s", severity, asset.host, evidence[:120])
        else:
            finding.last_seen = now
            # não sobrescreve status (triaged/reported) se já foi avaliado manualmente

        return finding, is_new

    # ---------- Diff / consultas ----------

    def new_assets_since(self, program_id: int, since: datetime) -> list[Asset]:
        return (
            self.session.query(Asset)
            .filter(Asset.program_id == program_id, Asset.first_seen >= since)
            .all()
        )

    def new_findings_since(self, program_id: int, since: datetime) -> list[Finding]:
        return (
            self.session.query(Finding)
            .join(Asset)
            .filter(Asset.program_id == program_id, Finding.first_seen >= since)
            .all()
        )

    def pending_triage(self, program_id: int) -> list[Finding]:
        return (
            self.session.query(Finding)
            .join(Asset)
            .filter(Asset.program_id == program_id, Finding.status == "new")
            .all()
        )

    # ---------- Scan runs (orquestração) ----------

    def start_run(self, program_id: int, mode: str = "standard") -> ScanRun:
        run = ScanRun(program_id=program_id, mode=mode, state="scope_sync", started_at=datetime.utcnow())
        self.session.add(run)
        self.session.flush()
        return run

    def set_run_state(self, run: ScanRun, state: str) -> None:
        run.state = state
        if state in ("done", "error"):
            run.finished_at = datetime.utcnow()
        self.session.commit()

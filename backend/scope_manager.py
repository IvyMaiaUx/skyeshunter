"""
scope_manager.py
Módulo 0 do SkyesHunter — porteiro de escopo.

Nenhum outro módulo (recon_engine, archive_harvester, js_harvester, vuln_scanner)
deve disparar uma requisição contra um host sem passar por filter_in_scope() antes.

Sync:
  - HackerOne: API oficial de hacker (requer token de API do usuário).
      GET https://api.hackerone.com/v1/hackers/programs
      GET https://api.hackerone.com/v1/hackers/programs/{handle}/structured_scopes
  - Bugcrowd: não tem API pública de escopo equivalente. Use import_scope_from_csv()
      ou cole manualmente — não force scraping agressivo da plataforma.
"""
from __future__ import annotations

import fnmatch
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable

import httpx
from sqlalchemy.orm import Session

from models import Program, ScopeEntry
from scope_rules import host_matches

logger = logging.getLogger("skyeshunter.scope")


@dataclass
class ScopeCheckResult:
    host: str
    in_scope: bool
    program_id: int | None
    matched_entry: str | None = None
    reason: str = ""


class ScopeManager:
    def __init__(self, session: Session):
        self.session = session

    # ---------- Sync ----------

    def sync_hackerone(self, api_username: str, api_token: str) -> int:
        """
        Puxa programas elegíveis e seus escopos estruturados da API da HackerOne.
        Retorna o número de programas sincronizados.
        """
        auth = (api_username, api_token)
        synced = 0

        with httpx.Client(auth=auth, timeout=30.0) as client:
            resp = client.get("https://api.hackerone.com/v1/hackers/programs")
            resp.raise_for_status()
            programs_data = resp.json().get("data", [])

            for p in programs_data:
                handle = p["attributes"]["handle"]
                program = self._upsert_program(platform="hackerone", handle=handle, name=p["attributes"].get("name", handle))

                scope_resp = client.get(
                    f"https://api.hackerone.com/v1/hackers/programs/{handle}/structured_scopes"
                )
                if scope_resp.status_code != 200:
                    logger.warning("Falha ao buscar escopo de %s: %s", handle, scope_resp.status_code)
                    continue

                scopes = scope_resp.json().get("data", [])
                for s in scopes:
                    attrs = s["attributes"]
                    self._upsert_scope_entry(
                        program=program,
                        asset_identifier=attrs.get("asset_identifier", ""),
                        asset_type=attrs.get("asset_type", "other"),
                        eligibility="eligible" if attrs.get("eligible_for_bounty", True) else "ineligible",
                        instruction=attrs.get("instruction", ""),
                    )
                program.last_synced = datetime.utcnow()
                synced += 1

        self.session.commit()
        logger.info("Sincronizados %d programas da HackerOne", synced)
        return synced

    def import_scope_from_csv(self, platform: str, handle: str, name: str, csv_path: str) -> int:
        """
        Fallback manual (principalmente para Bugcrowd): CSV com colunas
        asset_identifier,asset_type,eligibility,instruction
        """
        import csv

        program = self._upsert_program(platform=platform, handle=handle, name=name)
        count = 0
        with open(csv_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                self._upsert_scope_entry(
                    program=program,
                    asset_identifier=row["asset_identifier"].strip(),
                    asset_type=row.get("asset_type", "other").strip(),
                    eligibility=row.get("eligibility", "eligible").strip(),
                    instruction=row.get("instruction", "").strip(),
                )
                count += 1
        program.last_synced = datetime.utcnow()
        self.session.commit()
        logger.info("Importadas %d entradas de escopo para %s via CSV", count, handle)
        return count

    def _upsert_program(self, platform: str, handle: str, name: str) -> Program:
        program = self.session.query(Program).filter_by(handle=handle).one_or_none()
        if program is None:
            program = Program(platform=platform, handle=handle, name=name)
            self.session.add(program)
            self.session.flush()
        else:
            program.name = name
        return program

    def _upsert_scope_entry(
        self, program: Program, asset_identifier: str, asset_type: str, eligibility: str, instruction: str
    ) -> ScopeEntry:
        entry = (
            self.session.query(ScopeEntry)
            .filter_by(program_id=program.id, asset_identifier=asset_identifier)
            .one_or_none()
        )
        if entry is None:
            entry = ScopeEntry(
                program_id=program.id,
                asset_identifier=asset_identifier,
                asset_type=asset_type,
                eligibility=eligibility,
                instruction=instruction,
            )
            self.session.add(entry)
        else:
            entry.asset_type = asset_type
            entry.eligibility = eligibility
            entry.instruction = instruction
            entry.updated_at = datetime.utcnow()
        return entry

    # ---------- Checagem de escopo ----------

    def is_in_scope(self, host: str, program_id: int) -> ScopeCheckResult:
        entries = self.session.query(ScopeEntry).filter_by(program_id=program_id, eligibility="eligible").all()
        for entry in entries:
            if host_matches(entry.asset_identifier, host):
                kind = "wildcard match" if entry.asset_identifier.strip().startswith("*.") else "exact match"
                return ScopeCheckResult(host, True, program_id, entry.asset_identifier, kind)
        return ScopeCheckResult(host, False, program_id, None, "no matching scope entry")

    def filter_in_scope(self, hosts: Iterable[str], program_id: int) -> list[str]:
        """Usado por todos os outros módulos antes de disparar qualquer requisição."""
        allowed = []
        for h in hosts:
            result = self.is_in_scope(h, program_id)
            if result.in_scope:
                allowed.append(h)
            else:
                logger.debug("Fora de escopo, descartado: %s (%s)", h, result.reason)
        return allowed

    def get_rate_limit(self, program_id: int) -> float:
        program = self.session.query(Program).get(program_id)
        return program.rate_limit_rps if program else 1.0

    def is_aggressive_allowed(self, program_id: int) -> bool:
        program = self.session.query(Program).get(program_id)
        return bool(program and program.aggressive_allowed)

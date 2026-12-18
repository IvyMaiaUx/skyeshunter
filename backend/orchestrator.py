"""
orchestrator.py
Amarra scope_manager + state_store e conecta com os motores nativos do SkyesHunter:
- cloudflare_detector
- recon_engine
- archive_harvester
- js_harvester
- vuln_scanner (ScanOptions + scan_hosts integrado)
- smart_fuzzer
"""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from datetime import datetime

from models import init_db, Program
from scope_manager import ScopeManager
from state_store import StateStore

from cloudflare_detector import CloudflareDetector
from recon_engine import ReconEngine
from archive_harvester import ArchiveUrlHarvester
from js_harvester import JsHarvester
from vuln_scanner import VulnScanner, ScanOptions, scan_hosts
from smart_fuzzer import SmartFuzzerEngine

logger = logging.getLogger("skyeshunter.orchestrator")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")

_program_locks: dict[int, asyncio.Lock] = defaultdict(asyncio.Lock)

cf_detector = CloudflareDetector()
recon_engine = ReconEngine()
archive_harvester = ArchiveUrlHarvester()
js_harvester = JsHarvester()
smart_fuzzer = SmartFuzzerEngine()


async def run_scan_for_program(program_id: int, session_factory, mode: str = "standard") -> None:
    lock = _program_locks[program_id]

    if lock.locked():
        logger.warning("Já existe um scan em andamento para o programa %d — ignorando novo disparo.", program_id)
        return

    async with lock:
        session = session_factory()
        scope = ScopeManager(session)
        store = StateStore(session)

        run = store.start_run(program_id, mode=mode)
        logger.info("[programa %d] run %d iniciada (modo=%s)", program_id, run.id, mode)

        try:
            # 1. SCOPE SYNC
            store.set_run_state(run, "scope_sync")
            program = session.query(Program).filter_by(id=program_id).first()
            if not program:
                logger.error("Programa %d não encontrado no banco.", program_id)
                store.set_run_state(run, "error")
                return

            # 2. WAF & PREFLIGHT
            store.set_run_state(run, "preflight")
            target_main = program.handle
            http_info = await cf_detector.check_http(target_main)
            if http_info.get("has_cloudflare"):
                program.waf_detected = True
                session.commit()
                logger.info("[programa %d] Cloudflare detectado! Flag waf_detected ativada.", program_id)

            # 3. RECON
            store.set_run_state(run, "recon")
            max_probes = 40 if mode == "aggressive" else 20
            raw_recon = await recon_engine.run_discovery_pipeline(target_main, max_probes=max_probes)
            
            discovered_hosts = [h["host"] for h in raw_recon.get("alive_hosts", [])]
            in_scope_hosts = scope.filter_in_scope(discovered_hosts, program_id)

            seen_hosts = set()
            for host in in_scope_hosts:
                asset, is_new = store.upsert_asset(program_id, host, source_module="recon_engine")
                seen_hosts.add(host)
                if is_new:
                    logger.info("[programa %d] Novo alvo in-scope descoberto: %s", program_id, host)

            store.mark_dead_assets(program_id, seen_hosts)

            # 4. HARVEST (Archive + JS com re-filtro de escopo)
            store.set_run_state(run, "harvest")
            
            arch_urls = await archive_harvester.fetch_wayback_urls(target_main, max_urls=200)
            in_scope_arch_urls = scope.filter_in_scope(arch_urls, program_id)
            for u in in_scope_arch_urls:
                store.upsert_asset(program_id, u, source_module="archive_harvester")

            all_js = []
            for h in raw_recon.get("alive_hosts", []):
                if h.get("host") in in_scope_hosts and h.get("js_urls"):
                    all_js.extend(h["js_urls"])

            unique_js = list(set(all_js))
            if unique_js:
                js_result = await js_harvester.analyze_js_files(unique_js)
                for sec in js_result.get("secrets", []):
                    main_asset, _ = store.upsert_asset(program_id, target_main, source_module="js_harvester")
                    store.upsert_finding(
                        main_asset,
                        module="js_harvester",
                        evidence=f"{sec['type']} em {sec['source_js']} (Entropy: {sec['entropy']})",
                        severity=sec["confidence"].lower()
                    )

            # 5. SCAN (vuln_scanner integrado com rate limit e StateStore)
            store.set_run_state(run, "scan")
            rate_limit = scope.get_rate_limit(program_id)
            aggressive_ok = scope.is_aggressive_allowed(program_id)
            
            if program.waf_detected:
                rate_limit = min(rate_limit, 2.0)
                aggressive_ok = False

            effective_mode = mode if (mode != "aggressive" or aggressive_ok) else "standard"
            logger.info(
                "[programa %d] scan com rate_limit=%.2f req/s, modo_efetivo=%s",
                program_id, rate_limit, effective_mode,
            )

            # Invoca o scan_hosts do novo vuln_scanner
            scan_opts = ScanOptions(rate_limit_rps=rate_limit)
            await scan_hosts(
                program_id=program_id,
                hosts=in_scope_hosts,
                store=store,
                options=scan_opts
            )

            store.set_run_state(run, "done")
            logger.info("[programa %d] run %d concluída com sucesso!", program_id, run.id)

        except Exception:
            logger.exception("[programa %d] run %d falhou", program_id, run.id)
            store.set_run_state(run, "error")
        finally:
            session.close()


async def run_all_programs(program_ids: list[int], db_url: str = "sqlite:///skyeshunter.db", mode: str = "standard"):
    _, session_factory = init_db(db_url)
    await asyncio.gather(*(run_scan_for_program(pid, session_factory, mode) for pid in program_ids))


if __name__ == "__main__":
    pass

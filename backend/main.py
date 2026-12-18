import asyncio
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
from cloudflare_detector import CloudflareDetector
from noise_filter import AntiNoiseEngine
from recon_engine import ReconEngine
from js_harvester import JsHarvester
from vuln_scanner import VulnScanner
from authorization import AuthorizationRequired, require_authorization
import httpx
from dataclasses import asdict
from archive_harvester import ArchiveUrlHarvester
from smart_fuzzer import SmartFuzzerEngine

app = FastAPI(title="SkyesHunter Core Engine", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

cf_detector = CloudflareDetector()
noise_filter = AntiNoiseEngine()
recon_engine = ReconEngine()
js_harvester = JsHarvester()
vuln_scanner = VulnScanner()
archive_harvester = ArchiveUrlHarvester()
smart_fuzzer = SmartFuzzerEngine()

class ScanTargetRequest(BaseModel):
    target: str
    mode: str = "standard"
    i_have_authorization: bool = False

class JsAnalyzeRequest(BaseModel):
    js_urls: List[str]
    i_have_authorization: bool = False

def _guard(req):
    try:
        require_authorization(getattr(req, "i_have_authorization", False))
    except AuthorizationRequired as e:
        raise HTTPException(status_code=403, detail=str(e))

@app.get("/")
def read_root():
    return {"status": "online", "app": "SkyesHunter Core", "version": "1.0.0"}

@app.post("/api/preflight")
async def run_preflight(req: ScanTargetRequest):
    _guard(req)
    clean_domain = req.target.replace("https://", "").replace("http://", "").split("/")[0]
    dns_info = await cf_detector.check_dns(clean_domain)
    http_info = await cf_detector.check_http(req.target)
    
    return {
        "target": req.target,
        "clean_domain": clean_domain,
        "dns": dns_info,
        "cloudflare_waf": http_info,
        "safe_to_scan": not http_info.get("waf_blocking_active", False)
    }

@app.post("/api/scan/recon")
async def run_recon(req: ScanTargetRequest):
    _guard(req)
    clean_domain = req.target.replace("https://", "").replace("http://", "").split("/")[0]
    max_hosts = 40 if req.mode == "aggressive" else 20
    recon_data = await recon_engine.run_discovery_pipeline(clean_domain, max_probes=max_hosts)
    return recon_data

@app.post("/api/scan/js")
async def run_js_harvest(req: JsAnalyzeRequest):
    _guard(req)
    analysis = await js_harvester.analyze_js_files(req.js_urls)
    return analysis

@app.post("/api/scan/archive")
async def run_archive_harvest(req: ScanTargetRequest):
    _guard(req)
    clean_domain = req.target.replace("https://", "").replace("http://", "").split("/")[0]
    urls = await archive_harvester.fetch_wayback_urls(clean_domain, max_urls=300)
    classified = archive_harvester.classify_parameters(urls)
    return {
        "total_urls": len(urls),
        "urls": urls[:100],
        "classified": classified
    }

@app.post("/api/scan/fuzz")
async def run_fuzz(req: ScanTargetRequest):
    """Fuzzer inteligente de diretórios com filtro de Soft-404 e geração de curl PoCs."""
    _guard(req)
    concurrency = 25 if req.mode.lower() == "aggressive" else 10
    fuzz_data = await smart_fuzzer.run_fuzz(req.target, concurrency=concurrency)
    return fuzz_data

@app.post("/api/scan/vulns")
async def run_vuln_audit(req: ScanTargetRequest):
    _guard(req)
    async with httpx.AsyncClient(follow_redirects=True) as client:
        findings = await vuln_scanner.scan_host(client, req.target)
    return {"target": req.target, "findings": [asdict(f) for f in findings]}

"""
vuln_scanner.py
Módulo 5 do SkyesHunter — Motor de Auditoria & Vulnerabilidades Reais.
Equivalente a: Nuclei (templates de misconfigurations e exposures), com filtro Anti-Noise.

Checagens:
  - CORS real: só acusa se origin refletido E Access-Control-Allow-Credentials: true
  - Exposição de arquivos críticos: valida assinatura real do conteúdo, não só status 200
  - GraphQL introspection: testa __typename em endpoints comuns
  - Security headers: ausência de X-Frame-Options/CSP, vazamento de versão no header Server

Uso: scan_hosts() respeita rate_limit_rps vindo do ScopeManager e grava tudo
via StateStore (dedup automática por fingerprint).
"""
from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field

import httpx

from state_store import StateStore

logger = logging.getLogger("skyeshunter.vuln_scanner")

USER_AGENT = "SkyesHunter/1.0 (+bug-bounty-research)"

# path -> (nome, regex de assinatura real que confirma exposição genuína)
CRITICAL_FILES: dict[str, tuple[str, re.Pattern]] = {
    ".git/HEAD": ("Git HEAD exposto", re.compile(r"ref:\s*refs/heads/")),
    ".env": (".env exposto", re.compile(r"^[A-Z_]+=.+", re.MULTILINE)),
    "swagger.json": ("Swagger/OpenAPI exposto", re.compile(r'"(swagger|openapi)"\s*:')),
    "package.json": ("package.json exposto", re.compile(r'"name"\s*:\s*".+"')),
}

GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql"]

SECURITY_HEADERS_EXPECTED = ["x-frame-options", "content-security-policy"]


@dataclass
class VulnFinding:
    host: str
    check: str
    severity: str
    evidence: str


@dataclass
class ScanOptions:
    rate_limit_rps: float = 1.0
    timeout: float = 10.0
    user_agent: str = USER_AGENT


class VulnScanner:
    def __init__(self, options: ScanOptions | None = None):
        self.options = options or ScanOptions()
        self._min_interval = 1.0 / max(self.options.rate_limit_rps, 0.01)

    async def scan_host(self, client: httpx.AsyncClient, host: str) -> list[VulnFinding]:
        findings: list[VulnFinding] = []
        base_url = host if host.startswith("http") else f"https://{host}"

        findings += await self._check_cors(client, base_url, host)
        findings += await self._check_critical_files(client, base_url, host)
        findings += await self._check_graphql_introspection(client, base_url, host)
        findings += await self._check_security_headers(client, base_url, host)

        return findings

    async def _throttled_get(self, client: httpx.AsyncClient, url: str, **kwargs) -> httpx.Response | None:
        try:
            await asyncio.sleep(self._min_interval)
            return await client.get(url, timeout=self.options.timeout, **kwargs)
        except httpx.HTTPError as e:
            logger.debug("Falha ao requisitar %s: %s", url, e)
            return None

    # ---------- Checagens ----------

    async def _check_cors(self, client: httpx.AsyncClient, base_url: str, host: str) -> list[VulnFinding]:
        evil_origin = "https://evil-skyeshunter-test.com"
        resp = await self._throttled_get(
            client, base_url, headers={"Origin": evil_origin, "User-Agent": self.options.user_agent}
        )
        if resp is None:
            return []

        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()

        # Anti-Noise: só acusa se origin for refletido E credentials=true.
        # CORS público (acao='*') sem credentials NÃO é vulnerabilidade.
        if acao == evil_origin and acac == "true":
            return [
                VulnFinding(
                    host=host,
                    check="cors_misconfiguration",
                    severity="high",
                    evidence=f"Origin refletido ({acao}) com Access-Control-Allow-Credentials: true",
                )
            ]
        return []

    async def _check_critical_files(self, client: httpx.AsyncClient, base_url: str, host: str) -> list[VulnFinding]:
        results = []
        for path, (label, signature) in CRITICAL_FILES.items():
            url = f"{base_url.rstrip('/')}/{path}"
            resp = await self._throttled_get(client, url, headers={"User-Agent": self.options.user_agent})
            if resp is None or resp.status_code != 200:
                continue

            body = resp.text[:5000]
            # Anti-Noise: exige assinatura real no corpo, não apenas status 200
            # (evita soft-404 de hosts que devolvem 200 com página de erro pequena)
            content_type = resp.headers.get("content-type", "").lower()
            if path.endswith(".json") and "html" in content_type:
                continue

            if len(body) < 20 or not signature.search(body):
                continue

            results.append(
                VulnFinding(
                    host=host,
                    check=f"exposed_file:{path}",
                    severity="high" if path in (".git/HEAD", ".env") else "medium",
                    evidence=f"{label} em {url} (assinatura confirmada)",
                )
            )
        return results

    async def _check_graphql_introspection(
        self, client: httpx.AsyncClient, base_url: str, host: str
    ) -> list[VulnFinding]:
        results = []
        for path in GRAPHQL_PATHS:
            url = f"{base_url.rstrip('/')}{path}"
            try:
                await asyncio.sleep(self._min_interval)
                resp = await client.post(
                    url,
                    json={"query": "{ __typename }"},
                    headers={"User-Agent": self.options.user_agent},
                    timeout=self.options.timeout,
                )
            except httpx.HTTPError:
                continue

            if resp.status_code == 200 and "__typename" in resp.text:
                results.append(
                    VulnFinding(
                        host=host,
                        check="graphql_introspection",
                        severity="medium",
                        evidence=f"Endpoint GraphQL responde a __typename em {url}",
                    )
                )
        return results

    async def _check_security_headers(self, client: httpx.AsyncClient, base_url: str, host: str) -> list[VulnFinding]:
        resp = await self._throttled_get(client, base_url, headers={"User-Agent": self.options.user_agent})
        if resp is None:
            return []

        results = []
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}

        missing = [h for h in SECURITY_HEADERS_EXPECTED if h not in headers_lower]
        if missing:
            results.append(
                VulnFinding(
                    host=host,
                    check="missing_security_headers",
                    severity="low",
                    evidence=f"Headers ausentes: {', '.join(missing)}",
                )
            )

        server_header = headers_lower.get("server", "")
        if re.search(r"/\d+\.\d+", server_header):  # ex: nginx/1.18.0
            results.append(
                VulnFinding(
                    host=host,
                    check="server_version_leak",
                    severity="low",
                    evidence=f"Header Server vaza versão: {server_header}",
                )
            )

        return results


async def scan_hosts(
    program_id: int,
    hosts: list[str],
    store: StateStore,
    options: ScanOptions | None = None,
) -> list[VulnFinding]:
    """
    Escaneia uma lista de hosts JÁ FILTRADOS pelo ScopeManager e grava os
    achados no StateStore (dedup automática por fingerprint).
    """
    scanner = VulnScanner(options)
    all_findings: list[VulnFinding] = []

    async with httpx.AsyncClient(follow_redirects=True) as client:
        for host in hosts:  # sequencial por host para respeitar rate_limit_rps de forma previsível
            host_findings = await scanner.scan_host(client, host)
            all_findings.extend(host_findings)

            if host_findings:
                asset, _ = store.upsert_asset(program_id, host, source_module="vuln_scanner")
                for vf in host_findings:
                    store.upsert_finding(asset, module="vuln_scanner", evidence=vf.evidence, severity=vf.severity)
                store.session.commit()

    logger.info("Scan concluído: %d hosts, %d achados", len(hosts), len(all_findings))
    return all_findings

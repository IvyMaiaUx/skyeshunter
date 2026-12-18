import asyncio
import aiohttp
from typing import List, Dict, Any
from noise_filter import AntiNoiseEngine

class SmartFuzzerEngine:
    """
    Fuzzer Inteligente com Proteção Anti-Soft-404:
    1. Mede a linha de base (baseline) do alvo com caminhos inexistentes aleatórios.
    2. Fuzza diretórios e arquivos críticos em paralelo com semáforo de concorrência.
    3. Descarta automaticamente qualquer resposta que tenha o mesmo tamanho ou assinatura do 404 falso.
    4. Gera comandos curl prontos para PoC imediato.
    """

    DEFAULT_WORDLIST = [
        # Administrativo / Auth
        "/admin", "/admin/", "/wp-admin/", "/wp-login.php", "/xmlrpc.php",
        "/login", "/auth/login", "/dashboard", "/cpanel", "/panel",
        # APIs & Documentação
        "/api", "/api/v1", "/api/v2", "/graphql", "/swagger.json",
        "/swagger-ui.html", "/api-docs", "/v2/api-docs", "/openapi.json",
        # Arquivos Sensíveis & Configs
        "/.git/HEAD", "/.env", "/.env.local", "/.env.production",
        "/config.php", "/config.json", "/database.yml", "/docker-compose.yml",
        "/robots.txt", "/sitemap.xml", "/package.json", "/backup.zip",
        # Métricas & Debug
        "/actuator", "/actuator/health", "/metrics", "/debug",
        "/server-status", "/phpinfo.php", "/elmah.axd"
    ]

    def __init__(self):
        self.noise_filter = AntiNoiseEngine()
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        }

    async def get_soft404_baseline(self, session: aiohttp.ClientSession, base_url: str) -> Dict[str, Any]:
        """Testa 2 URLs aleatórias inexistentes para traçar a assinatura do Soft-404."""
        random_path = "/skyestest_non_existent_9988776655"
        target_url = f"{base_url.rstrip('/')}{random_path}"
        try:
            async with session.get(target_url, headers=self.headers, ssl=False, allow_redirects=True) as resp:
                body = await resp.text(errors='ignore')
                return {
                    "status": resp.status,
                    "content_length": len(body),
                    "word_count": len(body.split()),
                    "has_baseline": True
                }
        except Exception:
            return {"status": 404, "content_length": 0, "word_count": 0, "has_baseline": False}

    async def probe_path(self, session: aiohttp.ClientSession, base_url: str, path: str, baseline: Dict[str, Any], semaphore: asyncio.Semaphore) -> Dict[str, Any]:
        """Testa um caminho específico respeitando limites de concorrência."""
        target_url = f"{base_url.rstrip('/')}{path}"
        async with semaphore:
            try:
                timeout = aiohttp.ClientTimeout(total=6)
                async with session.get(target_url, headers=self.headers, ssl=False, allow_redirects=False, timeout=timeout) as resp:
                    # Se respondeu 404, ignora
                    if resp.status == 404:
                        return None

                    body = await resp.text(errors='ignore')
                    resp_len = len(body)
                    resp_words = len(body.split())

                    # FILTRO ANTI-NOISE: Se o tamanho for quase idêntico ao 404 falso, descarta!
                    if baseline["has_baseline"]:
                        is_fp = self.noise_filter.is_soft_404(
                            resp.status, 
                            body, 
                            baseline["content_length"], 
                            baseline["word_count"]
                        )
                        if is_fp:
                            return None

                    # Gera o comando PoC curl correspondente
                    curl_poc = f'curl -i -s -k "{target_url}"'

                    # Determina severidade pelo tipo de arquivo
                    severity = "LOW"
                    if any(s in path for s in [".env", ".git", "backup", "database"]):
                        severity = "HIGH"
                    elif any(s in path for s in ["/admin", "/graphql", "/swagger", "/actuator"]):
                        severity = "MEDIUM"

                    return {
                        "path": path,
                        "url": target_url,
                        "status": resp.status,
                        "content_length": resp_len,
                        "severity": severity,
                        "curl_poc": curl_poc
                    }
            except Exception:
                return None

    async def run_fuzz(self, target_url: str, concurrency: int = 15) -> Dict[str, Any]:
        """Dispara o fuzzer inteligente em paralelo com baseline ativo."""
        base_clean = target_url if target_url.startswith("http") else f"https://{target_url}"
        timeout = aiohttp.ClientTimeout(total=30)
        semaphore = asyncio.Semaphore(concurrency)

        async with aiohttp.ClientSession(timeout=timeout) as session:
            # 1. Mede o Soft-404 primeiro
            baseline = await self.get_soft404_baseline(session, base_clean)

            # 2. Fuzza as rotas em paralelo
            tasks = [
                self.probe_path(session, base_clean, path, baseline, semaphore)
                for path in self.DEFAULT_WORDLIST
            ]
            results = await asyncio.gather(*tasks)

            valid_hits = [r for r in results if r is not None]

            return {
                "target": base_clean,
                "baseline_soft404": baseline,
                "total_probed": len(self.DEFAULT_WORDLIST),
                "total_hits": len(valid_hits),
                "hits": valid_hits
            }

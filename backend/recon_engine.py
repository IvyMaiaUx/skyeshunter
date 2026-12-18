import asyncio
import aiohttp
import dns.resolver
import re
from typing import List, Dict, Any

class ReconEngine:
    """
    Motor de Reconhecimento e Descoberta de Ativos:
    - Enumeração passiva de subdomínios (CT Logs)
    - Resolução DNS assíncrona
    - HTTP Probe rápido (Status, Title, Servidor, Tamanho)
    - Extração de arquivos JavaScript
    """

    def __init__(self):
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        }

    async def get_subdomains_crtsh(self, domain: str) -> List[str]:
        """Consulta passiva de subdomínios via Certificate Transparency (crt.sh)."""
        clean_domain = domain.replace("www.", "")
        url = f"https://crt.sh/?q=%25.{clean_domain}&output=json"
        subdomains = set()

        try:
            timeout = aiohttp.ClientTimeout(total=12)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url, headers=self.headers, ssl=False) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for entry in data:
                            name_val = entry.get("name_value", "")
                            for sub in name_val.split("\n"):
                                sub = sub.strip().lower()
                                if "*" not in sub and sub.endswith(clean_domain):
                                    subdomains.add(sub)
        except Exception:
            pass

        # Adiciona o próprio domínio e www como garantia
        subdomains.add(clean_domain)
        subdomains.add(f"www.{clean_domain}")
        return sorted(list(subdomains))

    async def probe_http(self, target_host: str) -> Dict[str, Any]:
        """Testa se um host responde via HTTP/HTTPS e captura metadados essenciais."""
        protocols = [f"https://{target_host}", f"http://{target_host}"]
        
        timeout = aiohttp.ClientTimeout(total=6)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for url in protocols:
                try:
                    async with session.get(url, headers=self.headers, allow_redirects=True, ssl=False) as resp:
                        body = await resp.text(errors='ignore')
                        
                        # Extrai título da página
                        title_match = re.search(r'<title>(.*?)</title>', body, re.IGNORECASE | re.DOTALL)
                        title = title_match.group(1).strip() if title_match else "Sem título"
                        # Limpa quebras de linha no título
                        title = re.sub(r'\s+', ' ', title)[:60]

                        # Extrai scripts JS para a próxima fase
                        js_files = re.findall(r'<script[^>]+src=["\'](.*?.js(?:\?.*?)?)["\']', body, re.IGNORECASE)
                        clean_js_urls = []
                        for js in js_files:
                            if js.startswith("//"):
                                clean_js_urls.append(f"https:{js}")
                            elif js.startswith("/"):
                                clean_js_urls.append(f"{url.rstrip('/')}{js}")
                            elif js.startswith("http"):
                                clean_js_urls.append(js)

                        server = resp.headers.get("Server", "Desconhecido")
                        
                        return {
                            "host": target_host,
                            "live_url": str(resp.url),
                            "status": resp.status,
                            "title": title,
                            "server": server,
                            "content_length": len(body),
                            "js_files_count": len(clean_js_urls),
                            "js_urls": clean_js_urls[:10],
                            "is_alive": True
                        }
                except Exception:
                    continue

        return {
            "host": target_host,
            "live_url": None,
            "status": None,
            "title": None,
            "server": None,
            "content_length": 0,
            "js_files_count": 0,
            "js_urls": [],
            "is_alive": False
        }

    async def run_discovery_pipeline(self, domain: str, max_probes: int = 25):
        """Executa a descoberta completa e probes de forma concorrente."""
        subdomains = await self.get_subdomains_crtsh(domain)
        targets_to_probe = subdomains[:max_probes]

        tasks = [self.probe_http(sub) for sub in targets_to_probe]
        results = await asyncio.gather(*tasks)

        alive_hosts = [r for r in results if r["is_alive"]]
        return {
            "total_discovered": len(subdomains),
            "probed_count": len(targets_to_probe),
            "alive_count": len(alive_hosts),
            "alive_hosts": alive_hosts
        }

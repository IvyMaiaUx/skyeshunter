import asyncio
import aiohttp
from typing import List, Dict, Any

class ArchiveUrlHarvester:
    """
    Coletor passivo de URLs históricas (Wayback Machine).
    Permite descobrir endpoints e parâmetros arquivados sem enviar tráfego para o servidor do alvo.
    """

    def __init__(self):
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        }

    async def fetch_wayback_urls(self, domain: str, max_urls: int = 500) -> List[str]:
        """Consulta a API CDX da Wayback Machine de forma segura e passiva."""
        clean_domain = domain.replace("www.", "").replace("https://", "").replace("http://", "").split("/")[0]
        cdx_url = f"https://web.archive.org/cdx/search/cdx?url=*.{clean_domain}/*&output=json&fl=original&collapse=urlkey&limit={max_urls}"

        urls = set()
        try:
            timeout = aiohttp.ClientTimeout(total=15)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(cdx_url, headers=self.headers, ssl=False) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        # A primeira linha é o cabeçalho ['original']
                        for row in data[1:]:
                            if row and len(row) > 0:
                                u = row[0]
                                # Filtra assets estáticos binários
                                if not u.lower().endswith(('.png', '.jpg', '.jpeg', '.gif', '.svg', '.woff', '.woff2', '.ttf', '.eot')):
                                    urls.add(u)
        except Exception:
            pass

        return sorted(list(urls))

    def classify_parameters(self, urls: List[str]) -> Dict[str, List[str]]:
        """Classifica URLs por potenciais pontos de análise (parâmetros de redirecionamento, IDs, APIs)."""
        classification = {
            "api_endpoints": [],
            "id_endpoints": [],
            "redirect_candidates": [],
            "general_params": []
        }

        for u in urls:
            u_lower = u.lower()
            if "/api/" in u_lower or "/v1/" in u_lower or "/v2/" in u_lower or "/graphql" in u_lower:
                classification["api_endpoints"].append(u)
            elif "id=" in u_lower or "user_id=" in u_lower or "uuid=" in u_lower or "account=" in u_lower:
                classification["id_endpoints"].append(u)
            elif "redirect=" in u_lower or "url=" in u_lower or "dest=" in u_lower or "next=" in u_lower:
                classification["redirect_candidates"].append(u)
            elif "?" in u:
                classification["general_params"].append(u)

        return classification

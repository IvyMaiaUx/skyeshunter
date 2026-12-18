import asyncio
import aiohttp
import re
from typing import List, Dict, Any
from noise_filter import AntiNoiseEngine

class JsHarvester:
    """
    Motor de Extração e Análise de JavaScript:
    - Baixa arquivos JS em paralelo
    - Extrai endpoints de API (/api/v1/..., /v2/..., /graphql, /admin, etc.)
    - Identifica chaves e tokens (AWS, Google, Stripe, JWT, Generic API Keys)
    - Aplica Entropia de Shannon e filtro de padrões dummy para eliminar falsos positivos
    """

    def __init__(self):
        self.noise_filter = AntiNoiseEngine()
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        }

        # Regex compilados para endpoints interessantes
        self.endpoint_regex = re.compile(
            r"""(?:"|')((?:/api/|/v[1-9]/|/graphql|/admin|/auth|/user|/v[0-9]|/oauth|/internal/)[a-zA-Z0-9_\-/\.\?=&%]+)(?:"|')""",
            re.IGNORECASE
        )

        # Assinaturas de segredos conhecidos
        self.secret_patterns = [
            ("AWS Access Key", r"""(AKIA[0-9A-Z]{16})"""),
            ("Google API Key", r"""(AIza[0-9A-Za-z\-_]{35})"""),
            ("Stripe Standard Key", r"""(sk_live_[0-9a-zA-Z]{24})"""),
            ("Stripe Publishable Key", r"""(pk_live_[0-9a-zA-Z]{24})"""),
            ("JSON Web Token (JWT)", r"""(eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]+)"""),
            ("Generic Bearer / API Token", r"""(?i)(?:api_key|access_token|secret|token)[\s]*[:=][\s]*["']([a-zA-Z0-9_\-]{20,})["']""")
        ]

    async def fetch_js_content(self, session: aiohttp.ClientSession, js_url: str) -> str:
        """Faz download seguro de um arquivo JS."""
        try:
            timeout = aiohttp.ClientTimeout(total=8)
            async with session.get(js_url, headers=self.headers, ssl=False, timeout=timeout) as resp:
                if resp.status == 200:
                    return await resp.text(errors='ignore')
        except Exception:
            pass
        return ""

    async def analyze_js_files(self, js_urls: List[str]) -> Dict[str, Any]:
        """Analisa múltiplos arquivos JS de forma concorrente."""
        endpoints_found = set()
        secrets_found = []

        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            tasks = [self.fetch_js_content(session, url) for url in js_urls[:15]]
            contents = await asyncio.gather(*tasks)

            for js_url, content in zip(js_urls[:15], contents):
                if not content:
                    continue

                # 1. Extração de Endpoints de API
                matches = self.endpoint_regex.findall(content)
                for ep in matches:
                    # Filtra lixo e extensões estáticas comuns (.png, .css, etc.)
                    if not re.search(r'\.(png|jpg|jpeg|gif|css|svg|woff|woff2|ico)$', ep, re.IGNORECASE):
                        endpoints_found.add(ep)

                # 2. Varredura de Secrets com Filtro de Entropia
                for secret_type, pattern in self.secret_patterns:
                    candidates = re.findall(pattern, content)
                    for cand in set(candidates):
                        # Validação anti-ruído: remove placeholders e checa entropia matemática
                        validation = self.noise_filter.validate_secret(secret_type, cand, min_entropy=3.1)
                        if validation["is_valid_candidate"]:
                            secrets_found.append({
                                "type": secret_type,
                                "candidate_preview": cand[:12] + "..." + cand[-4:],
                                "entropy": validation["entropy"],
                                "source_js": js_url.split("/")[-1].split("?")[0],
                                "confidence": "HIGH" if validation["entropy"] > 3.8 else "MEDIUM"
                            })

        return {
            "endpoints": sorted(list(endpoints_found))[:50],
            "total_endpoints": len(endpoints_found),
            "secrets": secrets_found,
            "total_secrets": len(secrets_found)
        }

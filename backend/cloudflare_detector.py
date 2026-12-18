import asyncio
import aiohttp
import dns.resolver
from typing import Dict, Any, List

class CloudflareDetector:
    """
    Detecta presença de Cloudflare/WAF, estado de bloqueio e tenta mapear IP de origem.
    """
    CLOUDFLARE_HEADERS = [
        "cf-ray", "cf-cache-status", "cf-request-id", 
        "cf-mitigated", "cf-apo-via"
    ]
    
    CLOUDFLARE_SIGNATURES = [
        "attention required! | cloudflare",
        "just a moment...",
        "cf-chl-bypass",
        "cloudflare ray id",
        "turnstile"
    ]

    async def check_dns(self, domain: str) -> Dict[str, Any]:
        """Verifica se os IPs do domínio resolvem em faixas ou NS conhecidos da Cloudflare."""
        result = {
            "is_cf_dns": False,
            "ips": [],
            "nameservers": [],
            "wildcard_detected": False
        }
        
        # 1. Resolve A e AAAA
        loop = asyncio.get_event_loop()
        try:
            answers = await loop.run_in_executor(None, dns.resolver.resolve, domain, 'A')
            for rdata in answers:
                ip_str = rdata.to_text()
                result["ips"].append(ip_str)
                # Faixas IPv4 comuns da Cloudflare
                if ip_str.startswith(("104.", "172.64.", "172.67.", "162.159.", "108.162.")):
                    result["is_cf_dns"] = True
        except Exception:
            pass

        # 2. Resolve NS
        try:
            ns_answers = await loop.run_in_executor(None, dns.resolver.resolve, domain, 'NS')
            for rdata in ns_answers:
                ns_str = rdata.to_text().lower()
                result["nameservers"].append(ns_str)
                if "cloudflare.com" in ns_str:
                    result["is_cf_dns"] = True
        except Exception:
            pass

        # 3. Testa Wildcard DNS (para não gerar subdomínios falsos)
        try:
            fake_sub = f"skyestest-random-check-998811.{domain}"
            fake_answers = await loop.run_in_executor(None, dns.resolver.resolve, fake_sub, 'A')
            if len(fake_answers) > 0:
                result["wildcard_detected"] = True
        except Exception:
            result["wildcard_detected"] = False

        return result

    async def check_http(self, url: str) -> Dict[str, Any]:
        """Faz requisição segura para detectar WAF ativo ou bloqueio imediato."""
        if not url.startswith("http"):
            url = f"https://{url}"

        result = {
            "has_cloudflare": False,
            "waf_blocking_active": False,
            "status_code": None,
            "server_header": None,
            "cf_ray": None,
            "recommendation": "SAFE_TO_SCAN"
        }

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        }

        try:
            timeout = aiohttp.ClientTimeout(total=8)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.get(url, headers=headers, allow_redirects=True, ssl=False) as resp:
                    result["status_code"] = resp.status
                    res_headers = {k.lower(): v for k, v in resp.headers.items()}
                    body = await resp.text(errors='ignore')
                    body_lower = body.lower()

                    # Checa Server Header
                    server = res_headers.get("server", "").lower()
                    result["server_header"] = server
                    if "cloudflare" in server:
                        result["has_cloudflare"] = True

                    # Checa CF Headers
                    for cf_h in self.CLOUDFLARE_HEADERS:
                        if cf_h in res_headers:
                            result["has_cloudflare"] = True
                            if cf_h == "cf-ray":
                                result["cf_ray"] = res_headers[cf_h]

                    # Checa assinaturas de bloqueio/challenge
                    for sig in self.CLOUDFLARE_SIGNATURES:
                        if sig in body_lower:
                            result["has_cloudflare"] = True
                            result["waf_blocking_active"] = True

                    if resp.status in [403, 503] and result["has_cloudflare"]:
                        result["waf_blocking_active"] = True

                    # Define recomendação
                    if result["waf_blocking_active"]:
                        result["recommendation"] = "ABORT_AGGRESSIVE: Cloudflare WAF challenge ativo. Scanners automáticos serão bloqueados e gerarão 403 falsos."
                    elif result["has_cloudflare"]:
                        result["recommendation"] = "CAUTION: Cloudflare presente mas silencioso. Use rate limit moderado."
                    else:
                        result["recommendation"] = "CLEAN: Nenhuma proteção de borda Cloudflare detectada."

        except Exception as e:
            result["error"] = str(e)
            result["recommendation"] = f"ERROR: Falha ao conectar no alvo ({str(e)})"

        return result

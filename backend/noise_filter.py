import math
import re
from typing import Dict, Any, List

def shannon_entropy(data: str) -> float:
    """Calcula a entropia de Shannon de uma string."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    frequencies = {}
    for char in data:
        frequencies[char] = frequencies.get(char, 0) + 1
    for count in frequencies.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

class AntiNoiseEngine:
    """
    Motor encarregado de filtrar falsos positivos antes de gerar alertas.
    """
    def __init__(self):
        # Assinaturas comuns de soft-404 conhecidos
        self.known_404_signatures = [
            "page not found", "404 not found", "não encontrada",
            "página não encontrada", "does not exist", "error 404"
        ]

    def is_soft_404(self, status_code: int, body: str, baseline_len: int, baseline_words: int) -> bool:
        """
        Verifica se uma resposta 200 é na verdade uma página de erro disfarçada.
        """
        if status_code == 404:
            return True
        
        body_lower = body.lower()
        # Se contiver termos clássicos de 404 explícitos
        for sig in self.known_404_signatures:
            if sig in body_lower:
                return True
                
        # Se o tamanho e contagem de palavras for quase idêntico ao baseline de erro
        words = len(body.split())
        len_diff = abs(len(body) - baseline_len)
        word_diff = abs(words - baseline_words)
        
        # Se a variação for menor que 5% ou menos de 20 caracteres de diferença
        if baseline_len > 0 and (len_diff < 30 or (len_diff / baseline_len) < 0.05):
            return True
            
        return False

    def validate_cors(self, origin_sent: str, acao_header: str, acac_header: str, body: str) -> Dict[str, Any]:
        """
        Só marca CORS como verdadeiro positivo se houver real impacto.
        """
        is_vuln = False
        reasons = []

        if not acao_header:
            return {"is_vulnerable": False, "reason": "No ACAO header present"}

        # Se reflete a origem arbitrária enviada
        if acao_header == origin_sent or acao_header == "*":
            # Checa se credenciais estão explicitamente habilitadas
            has_credentials = (acac_header and acac_header.lower() == "true")
            
            if acao_header == "*" and has_credentials:
                # Browsers rejeitam wildcard com credenciais, então não é explorável via browser
                return {"is_vulnerable": False, "reason": "Wildcard '*' with credentials is blocked by browser specs"}
                
            if acao_header == origin_sent and has_credentials:
                is_vuln = True
                reasons.append("ACAO reflects untrusted Origin with Access-Control-Allow-Credentials: true")
            elif acao_header == origin_sent and not has_credentials:
                # Sem credenciais só importa se tiver dados sensíveis não públicos
                reasons.append("ACAO reflects Origin but without credentials (Low/Info impact)")
            elif acao_header == "*":
                reasons.append("ACAO is wildcard '*' without credentials (Public data only)")

        return {
            "is_vulnerable": is_vuln,
            "origin_reflected": acao_header,
            "credentials_allowed": acac_header == "true",
            "reasons": reasons
        }

    def validate_secret(self, key_name: str, key_value: str, min_entropy: float = 3.2) -> Dict[str, Any]:
        """
        Valida se um token capturado é de fato um segredo real ou apenas lixo/placeholder.
        """
        dummy_patterns = [
            "your_api_key", "dummy", "placeholder", "example",
            "test_key", "sample", "xxxx", "123456", "token_here"
        ]
        val_lower = key_value.lower()
        for dummy in dummy_patterns:
            if dummy in val_lower:
                return {"is_valid_candidate": False, "reason": f"Matches dummy pattern '{dummy}'"}

        entropy = shannon_entropy(key_value)
        if entropy < min_entropy:
            return {
                "is_valid_candidate": False, 
                "reason": f"Entropy too low ({entropy:.2f} < {min_entropy}), likely not a random secret"
            }

        return {
            "is_valid_candidate": True,
            "entropy": round(entropy, 2),
            "reason": "Passed entropy and pattern check"
        }

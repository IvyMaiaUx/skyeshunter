"""Regras puras de casamento de escopo, sem dependência de banco ou rede.

- ``exemplo.com`` casa só com ``exemplo.com``.
- ``*.exemplo.com`` casa com subdomínios (``api.exemplo.com``), não com a raiz.
- ``https://api.exemplo.com/v1`` casa com o host ``api.exemplo.com``.
- Domínio parecido (``evil-exemplo.com``, ``exemplo.com.evil.com``) nunca casa.
"""
from __future__ import annotations


def _clean(value: str) -> str:
    v = value.strip().lower()
    for prefix in ("https://", "http://"):
        if v.startswith(prefix):
            v = v[len(prefix):]
    return v.split("/")[0].split(":")[0].rstrip(".")


def host_matches(pattern: str, host: str) -> bool:
    p, h = _clean(pattern), _clean(host)
    if not p or not h:
        return False
    if p.startswith("*."):
        base = p[2:]
        return h.endswith("." + base)
    return p == h

"""Trava de autorização do SkyesHunter.

Nenhum endpoint de scan roda sem confirmação explícita, na requisição, de
que o alvo está dentro de um escopo autorizado (programa de bug bounty,
ativo próprio ou cliente que autorizou por escrito).
"""

AUTHORIZATION_ERROR = (
    "Scan recusado: confirme o escopo autorizado enviando "
    "i_have_authorization=true. Só escaneie programa de bug bounty, "
    "ativo próprio ou cliente que autorizou."
)


class AuthorizationRequired(Exception):
    """Levantada quando falta a confirmação de escopo autorizado."""


def require_authorization(confirmed) -> None:
    if confirmed is not True:
        raise AuthorizationRequired(AUTHORIZATION_ERROR)

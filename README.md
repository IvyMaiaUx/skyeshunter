# SkyesHunter

> **Uso só autorizado e dentro do escopo.** O SkyesHunter é uma ferramenta de
> recon para bug bounty: use apenas em programas que você participa, ativos
> próprios ou clientes que autorizaram por escrito. Todo endpoint de scan
> exige `i_have_authorization: true` na requisição e recusa sem essa
> confirmação. Escanear alvo fora de escopo pode violar as regras do programa
> e a lei.

Plataforma de reconhecimento para bug bounty com controle de escopo no centro:
o scope manager sincroniza o escopo estruturado da HackerOne (ou importa CSV,
útil para Bugcrowd) e os módulos de coleta só devem tocar host dentro do
escopo, respeitando rate limit por programa.

## Arquitetura

- `backend/` — FastAPI + SQLAlchemy (SQLite)
  - `scope_manager.py` / `scope_rules.py` — porteiro de escopo: domínio exato,
    wildcard `*.dominio` só para subdomínio, domínio parecido nunca casa
  - `recon_engine.py` — descoberta de hosts
  - `js_harvester.py` / `archive_harvester.py` — coleta de JS e URLs arquivadas
  - `smart_fuzzer.py` — fuzzing de diretórios com baseline de soft-404
  - `vuln_scanner.py` — CORS, arquivos críticos expostos, GraphQL, headers
  - `cloudflare_detector.py`, `noise_filter.py`, `state_store.py` — apoio
  - `authorization.py` — trava de autorização dos endpoints de scan
- `frontend/` — dashboard React + Vite + Tailwind

## Como rodar

Backend:

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

Exemplo de chamada autorizada:

```bash
curl -X POST http://localhost:8000/api/preflight \
  -H 'Content-Type: application/json' \
  -d '{"target":"https://alvo-do-programa.example","i_have_authorization":true}'
```

Sem `i_have_authorization: true`, a resposta é `403` e nada é escaneado.

## Testes

```bash
python3 -m unittest discover -s tests
```

Cobrem as regras de escopo (dentro/fora/wildcard/domínio parecido) e a trava
de autorização, sem rede.

## Limites honestos

- Projeto pessoal em evolução: nem todo módulo está ligado ao dashboard ainda.
- A sincronização com a HackerOne usa o token de API da própria usuária e não
  foi validada contra a API real nesta versão.
- Achado automático não é vulnerabilidade confirmada: valide manualmente,
  dentro das regras do programa, antes de reportar.

## Licença

MIT — Isabelle Maia. Parte do ecossistema VexorSec.

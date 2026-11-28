# MelliWIRE

Este repositório guarda o sistema.

Produto novo, ao lado do [codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp). Esse projeto não é alterado: ele só é chamado pela CLI (`index_repository`, `get_architecture`, `search_graph`, `search_code`, `trace_path`). Só entra sistema que o operador administra. O agente observa apenas os caminhos plantados e os sinais nativos de erro, nunca o disco inteiro e nunca o conteúdo dos arquivos.

## Estrutura do Repositório

```text
melliwire/
├── src/melliwire/
│   ├── cli.py              # CLI principal (init, enroll, zone, map, propose, review, plant, serve, agent)
│   ├── collector.py        # Coletor HMAC, anti-replay, deduplicação e ingestão de telemetria
│   ├── callback.py         # Roteador de callback Tier 1 (cache/bot) e Tier 2 (LLM stateful)
│   ├── adaptive.py         # Engine adaptativa de plantio automático em zonas vigiadas
│   ├── api.py              # Serviços de dados e endpoints da Console Web
│   ├── server.py           # Servidor HTTP loopback (Console Web + Coletor + Callback)
│   ├── db.py               # Persistência SQLite WAL, fila de escrita e migrações
│   ├── doctor.py           # Auditoria de privilégios, SACL, políticas e conectividade
│   ├── selftest.py         # Teste E2E controlado de leitura, alarme e limpeza
│   ├── secrets_store.py    # Proteção de segredos em repouso (DPAPI/ACLs) e caminhos padrão
│   ├── agent/              # Agente de host (Windows SACL / XML 4663, Linux auditd / inotify)
│   │   ├── host_agent.py   # Loop de coleta, heartbeat e sincronização de manifesto
│   │   ├── windows_sacl.py # Gestão de SeSecurityPrivilege, SACL (0x10003) e auditpol
│   │   ├── parsers.py      # Parsers XML 4663/4625/4907/4719/1102 e bookmarks
│   │   ├── aggregator.py   # Triagem local e agregação de recon_burst
│   │   └── path_norm.py    # Normalização segura de caminhos (NT Device, 8.3, ADS, UNC)
│   ├── engine/             # Núcleo de mapeamento, planejamento, validação e resposta
│   │   ├── map_adapter.py  # Adaptador codebase-memory-mcp e geração de MapDigest
│   │   ├── planner.py      # Planejador de iscas (LLM OpenAI-compatível + RulePlanner)
│   │   ├── validator.py    # Validação de políticas, raízes e exclusões
│   │   ├── planter.py      # Geração de tokens 128-bit e plantio seguro em disco
│   │   ├── responder.py    # Resposta HTTP simulada Tier 2 guiada pelo MapDigest
│   │   ├── redact.py       # Redação de segredos antes de envio ao modelo
│   │   ├── model_client.py # Cliente HTTP OpenAI-compatível
│   │   ├── setup_tools.py  # Setup local de indexador e modelos GGUF
│   │   ├── store.py        # Store auxiliar do engine
│   │   └── ui.py           # Interface desktop/CLI do mapa
│   ├── web/                # Console Web SPA servida em 127.0.0.1 (HTML/CSS/JS + mock_server)
│   └── reports/            # Exportação de relatórios HTML/SVG
├── docs/                   # Planos e documentos de arquitetura
├── tests/                  # Suíte de testes unitários e de integração (pytest)
└── pyproject.toml          # Metadados do pacote e script `melliwire`
```

## Passo a passo no Windows (PowerShell como Administrador)

> Os comandos `map`, `propose`, `review` e `plant` usam `MELLIWIRE_DB_PATH` quando o banco está fora do diretório padrão.

0. **Instalação (Python 3.12+):**

```powershell
git clone https://github.com/DeusData/melliwire.git
cd melliwire
pip install -e .
```

1. **Habilite a auditoria de sistema de arquivos (terminal Administrador):**

```powershell
auditpol /set /subcategory:"File System" /success:enable /failure:enable
```

2. **Inicialize o banco fora do repositório, enrole o projeto e cadastre a zona sandbox:**

> A pasta da zona (ex.: `deploy/sandbox`) precisa existir no repositório alvo e estar listada no `.gitignore` dele; caso contrário, o `zone add` recusa o cadastro.

```powershell
$env:MELLIWIRE_DB_PATH = "..\demo_state\demo_melliwire.db"
python -m melliwire.cli init --db $env:MELLIWIRE_DB_PATH
python -m melliwire.cli enroll --root ..\demo_fintech --host HOST-FINTECH-01 --name novapay-core --db $env:MELLIWIRE_DB_PATH
python -m melliwire.cli zone add --system <SYSTEM_ID> --host HOST-FINTECH-01 --path deploy/sandbox --cooldown 0 --db $env:MELLIWIRE_DB_PATH
```

3. **Mapeie o repositório antes de planejar ou plantar:**

```powershell
python -m melliwire.cli map --system <SYSTEM_ID>
python -m melliwire.cli propose --system <SYSTEM_ID> --rules
python -m melliwire.cli review --system <SYSTEM_ID> --yes
python -m melliwire.cli plant
```

4. **Suba o servidor (Console Web + Coletor + Callback) e conecte o agente elevado:**

> `MODEL_BASE_URL` e `MODEL_NAME` são opcionais antes do `serve`; se omitidas, o Tier 2 usa fallback determinístico.

```powershell
# Gere o código one-time de enrolamento do agente
python -c "from melliwire.collector import Collector; c = Collector(db_path=r'..\demo_state\demo_melliwire.db'); print(c.create_enroll_code(host_id='HOST-FINTECH-01')['code'])"

# Terminal 1 (servidor)
# $env:MODEL_BASE_URL = "http://127.0.0.1:11434/v1"
# $env:MODEL_NAME = "qwen2.5:0.5b"
python -m melliwire.cli serve --host 127.0.0.1 --port 8787 --db $env:MELLIWIRE_DB_PATH

# Terminal 2 (agente como Administrador, usando o código gerado acima)
python -m melliwire.cli agent enroll --collector http://127.0.0.1:8787 --code <ENROLL_CODE> --host HOST-FINTECH-01 --state-dir ..\demo_state\agent_state
python -m melliwire.cli agent run --state-dir ..\demo_state\agent_state --interval 1 --heartbeat-interval 5
```

5. **Verificação e testes:**

```powershell
python -m melliwire.cli doctor
python -m melliwire.cli selftest
pytest
```

## Como rodar o mapa

Sem argumentos, abre a janela:

```
python -m melliwire.engine
```

A primeira abertura baixa o indexador e o Qwen 2.5 0.5B e sobe o servidor local em `127.0.0.1:11434`. Os arquivos ficam em `%LOCALAPPDATA%\melliwire`, fora deste repositório. Com um caminho, imprime o JSON redigido e não abre a janela. Esse modo baixa o indexador se faltar, e não baixa o modelo.

A janela lista, com uma nota fixa de proteção: Config files 9, Calls 8, Routes 8, Hot functions 6, Folders 3, Languages 1. Calls também aparece como diagrama: quem chama fica à esquerda e a função chamada à direita. Lista vazia: `None in this repo.` Pasta sem código: `No code found in this folder.` Se a árvore de trabalho não tem fonte, o mapa usa o último commit. Pastas `.cursor` não entram. A janela ainda não planta isca.

## O que a primeira entrega faz

- Enrola um repositório, os hosts onde esse código roda e zonas de plantio pré-aprovadas.
- Monta um mapa estrutural e pede a um modelo, via API OpenAI-compatível, uma lista de arquivos isca.
- O operador aprova. A ferramenta grava só arquivos novos, com segredo gerado na máquina local, ou planta iscas automaticamente se o invasor esbarrar em uma zona vigiada.
- Um agente no host, elevado, emite alarme quando esse arquivo é aberto ou lido, com usuário e processo. Também monitora erros de acesso para agir rápido.
- O mesmo alarme também dispara se a URL embutida na isca for chamada fora da máquina, engajando o invasor em uma conversa simulada.
- Exibe o mapa de áreas atacadas e o log do ataque em uma aplicação visual rodando direto no terminal local.

Fica para depois, de propósito: editar arquivo que já existe, gatilho de banco, agente Linux, serviço Windows instalado, e-mail, driver de kernel, canário de nuvem (chave IAM). A troca para modelo local não espera essas fases: é o mesmo cliente HTTP, com outra URL.

## Fluxo

```mermaid
flowchart LR
  enroll[Enroll] --> cbm[CodebaseMemory]
  cbm --> digest[MapDigest]
  digest --> model[PlacementModel]
  digest --> rules[RulePlanner]
  model --> validator[Validator]
  rules --> validator
  validator --> review[Approval / Zones]
  review --> plant[Planter]
  plant --> inventory[(SQLite WAL)]
  inventory --> agent[HostAgent]
  agent -- "toque / blind / recon" --> collector[Collector]
  collector --> inventory
  collector --> webhook[Webhook]
  collector -- "recon ou 1o toque" --> adaptive[AdaptiveEngine]
  adaptive --> model
  callback[CallbackHit] --> router[DeceptionRouter]
  router -- "Tier 1: bot/cache" --> static[Static/CachedResp]
  router -- "Tier 2: stateful" --> responder[DeceptionResponder]
  digest -.-> responder
  static --> collector
  responder --> collector
  inventory --> console[Console & ReportEngine]
  digest -.-> console
```

## Mapa

O adaptador roda `codebase-memory-mcp cli` com o daemon já iniciado e grava um digest, não o código.

O digest leva: árvore de pastas ignorando `.git`, `node_modules`, `vendored` e lockfiles; linguagens e hotspots de `get_architecture`; arquivos de config, env, CI, Docker, Kubernetes e docs achados por `search_code`; rotas e serviços de `trace_path` nos modos `topology` e `run`; e `calls`, no máximo 12 linhas `caller -> callee`, de `trace_path` no modo `calls` para até três pontos de entrada.

Não entra no prompt valor de segredo, `.env` real, nem trecho de código. Se o índice não cobrir um caminho, `check_index_coverage` marca o buraco e o plantio não inventa lugar ali. Esse mesmo mapa guia o que a API simulada vai responder.

## Modelo

Um único cliente: `POST {base}/chat/completions`. Configuração: `MODEL_BASE_URL`, `MODEL_NAME`, `MODEL_API_KEY` opcional.

- A janela já sobe esse servidor local. O plantio pela janela ainda não pede sugestão ao modelo.
- Sem a janela, o mesmo cliente usa `MODEL_BASE_URL` ou `http://127.0.0.1:11434/v1`. Não há segundo planejador.
- O padrão continua o Qwen 2.5 0.5B. Para o Qwen 3.5 9B ou o Qwen 3.5 27B:

```
python -m melliwire.engine install 9b
python -m melliwire.engine install 27b
```

`python -m melliwire.engine install 9b --dry-run` mostra o arquivo sem baixar. Se o GGUF já está em `%LOCALAPPDATA%\melliwire\models`, o comando avisa e não baixa de novo. Na janela, o menu Model escolhe o modelo e Install sobe esse arquivo. A sugestão seguinte usa o modelo escolhido.

O modelo devolve JSON: caminho relativo novo, tipo (`env`, `config`, `doc`, `ci`, `k8s`, `home`), nome camuflado no estilo do repositório, e uma frase de porquê. Ou, no caso do callback, devolve os códigos e o corpo da resposta HTTP falsa. O valor do token nunca vem do modelo. Sem API, um gerador por regra propõe nomes genéricos (`.env.backup`) para o mapa não ficar parado.

Teto padrão: 15 iscas por repositório, no máximo 2 por diretório. Tudo é proposta até o operador aprovar no CLI/página local, exceto dentro das zonas automáticas que já têm seu orçamento (cota).

## Plantio

Cada token é gerado com um ID de 128 bits aleatório, sem prefixo nenhum (para o atacante não achar um e procurar o resto), mais uma URL `https://<id>.<dominio>/`. O ID é o que o alarme reconhece. O inventário (caminho, host, hash, status, origem) fica no SQLite do control plane, fora do repositório. Se esse banco vazar, as iscas deixam de servir.

O plantador recusa caminho fora da raiz enrolada, fuga da zona permitida, arquivo que já existe, e qualquer coisa na lista de exclusão. Primeira versão só cria arquivo. Remover apaga os arquivos listados no inventário e tira a auditoria do host. Commit no git é decisão do operador; apagar o arquivo não apaga clone nem histórico.

No runtime, a mesma isca pode ser copiada para um diretório de app no host enrolado na hora do ataque. Continua sendo arquivo novo, vigiado pelo mesmo agente.

## Agente e alarme

Ler arquivo não aparece em watcher comum de diretório. No Windows, a primeira versão usa auditoria de objeto, porque o operador está no Windows:

- O agente roda elevado.
- Liga a subcategoria de auditoria de sistema de arquivos só se ainda estiver desligada, e avisa que isso é mudança da máquina.
- Põe SACL de sucesso só no arquivo isca (leitura, escrita, exclusão). Evento 4663 só nasce onde existe SACL.
- Lê o log Security, filtra 4663 e erros `Access Denied` (4625), e manda ao coletor: id do token, usuário, processo, máscara de acesso, hora. Sem conteúdo de arquivo.

Backup e indexador (Defender, Windows Search) entram numa denylist configurável e gravam alarme em severidade baixa, para não esconder um acesso real.

Linux, fase seguinte: regra `auditd` só naqueles caminhos (`-p r`), com o mesmo payload. `inotify` fica como reserva e não traz processo.

O coletor deduplica o mesmo token + processo + host numa janela de 60 segundos. A aplicação visual local lista os alarmes e mostra gráficos do ataque. Um webhook opcional recebe o mesmo JSON. 

A URL dentro do arquivo cobre o caso em que a isca sai da máquina: o agente local não vê essa leitura. O hit cai na mesma tabela, com origem `callback`. Robôs recebem cache mudo (Tier 1), humanos caem na IA stateful (Tier 2).

## Dados

SQLite em modo WAL, um arquivo no control plane:

- `systems` e `approved_zones`: raiz do repo, hosts, zonas limite
- `proposals`: JSON do modelo, `draft` ou `approved` ou `rejected`
- `tokens`: id, caminho, host, hash, `planted`
- `callback_sessions`: histórico das conversas com os atacantes
- `alarms`: token, host, usuário, processo, origem (`file` ou `callback`), severidade, hora

Código em Python 3.12, biblioteca padrão (`sqlite3`, `http.server`, `urllib.request`). CLI `melliwire`. A página de alarmes, gráficos nativos SVG e aprovação são um HTML servido por esse processo, blindado contra requisições externas e sem depender de pacotes Node.js. O agente da primeira versão é o mesmo programa em `melliwire agent`, elevado.

## Fases

1. Control plane, inventário e enrolamento de raiz local e zonas autônomas.
2. Adaptador do codebase-memory-mcp e digest.
3. Planejador com o cliente de API e o gerador por regra.
4. Aprovação e plantio de arquivos novos, com remoção e TTL (expiração).
5. Agente Windows no 4663/4625 e a página de alarmes, mais o webhook.
6. URL de callback com roteador anti-robôs (Tier 1) e diálogo com LLM (Tier 2).
7. Aplicação visual SPA servida em loopback (127.0.0.1) com exportador de relatórios.
8. Apontar `MODEL_BASE_URL` para modelo local num teste de contrato.
9. Agente Linux (futuro).

## Testes da primeira entrega

- Digest de uma árvore fixture não inclui valor de `.env`.
- Plantador recusa caminho fora da raiz, fuga da zona aprovada e arquivo existente.
- Parser de um XML 4663 de fixture extrai processo e caminho.
- Dois eventos iguais na janela viram um alarme.
- Rajada de robôs no servidor de callback não gasta tokens (barrados no cache).
- Cliente de modelo contra um HTTP falso, inclusive uma URL `127.0.0.1`, devolve a lista de placements ou o corpo de API.
- Teste de descoberta atesta que o invasor não consegue mapear as iscas por padrão visual.

## Licença

Este repositório segue o modelo **Open Core**: o núcleo do MelliWIRE (CLI, agente de host, coletor, callback e console local) é distribuído sob a licença **Apache 2.0** (veja [LICENSE](LICENSE)). Recursos de gestão centralizada de frota, servidores gerenciados e conectores SIEM compõem a **Plataforma Enterprise** fechada.
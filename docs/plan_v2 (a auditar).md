# Honeywire — Especificação Técnica e Arquitetura do Sistema

Documento único e completo do sistema. Substitui a versão resumida do `README.md`; o `README` deve ficar apenas como visão de uma página apontando para cá.

Honeywire planta arquivos-isca (*honeytokens*) em repositórios e hosts que o operador administra, adapta a cobertura dinamicamente diante de sinais de reconhecimento ou toque inicial, e emite alarme quando uma isca é lida, alterada, apagada ou usada fora da máquina (engajando o adversário via simulação contextual de API). É um produto novo, ao lado do [codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp), que não é alterado: apenas consumido via CLI como fonte de mapa estrutural.

Premissa de escopo: **só entra sistema que o operador administra**, com ciência do responsável e dentro da política interna. Honeywire não é ferramenta de vigilância de terceiros nem de endpoint alheio.

---

#### 1. Objetivo

Detectar acesso não autorizado a material que deveria estar parado e sustentar engajamento controlado após o primeiro contato:
* leitura, cópia, alteração ou remoção de uma isca dentro de um host enrolado;
* antecipação de movimentação adversária por meio do plantio reativo de iscas em zonas pré-autorizadas diante de sinais de reconhecimento ou toque inicial;
* uso de uma isca fora do host (URL/credencial embutida chamada de outro lugar), com resposta adaptativa para capturar TTPs;
* perda de visibilidade (agente parado, política de auditoria desligada, log truncado, isca apagada ou modificada).

O sinal precisa chegar **sem fila humana**: o alarme nasce no coletor no momento do evento. A aprovação humana existe antes do plantio estático ou na definição de zonas pré-aprovadas (*approved zones*), nunca no caminho do alarme ou da resposta adaptativa.

#### 2. Não-objetivos

Fora de escopo, por decisão explícita:
* bloqueio, quarentena, resposta automática defensiva (kill/isolate) ou remediação no host;
* captura de conteúdo de arquivo, teclas, tela, memória ou tráfego de rede geral;
* varredura de disco inteiro ou monitoramento de caminhos não plantados (exceto leitura agregada de eventos nativos de falha de acesso/logon nas raízes enroladas);
* edição de arquivo existente, gatilho de banco, injeção de rota HTTP isca dentro da aplicação real de produção, driver de kernel, canário de nuvem (chave IAM);
* hospedagem do runtime do modelo (usa-se endpoint compatível com OpenAI, local ou hospedado);
* alta disponibilidade, multi-tenant, RBAC completo ou SSO;
* atuar em host que o operador não administra.

#### 3. Modelo de ameaça

##### 3.1 Adversários considerados

| Adversário | Capacidade | O que esperamos detectar |
| :--- | :--- | :--- |
| Usuário interno com acesso legítimo ao host | lê o filesystem, abre arquivos, copia para USB | 4663 de leitura na isca local |
| Processo comprometido rodando como usuário comum | lê, copia, apaga, procura segredos | 4663 + alarme de tamper se apagar + expansão lateral |
| Processo ou usuário em fase de reconhecimento | enumera diretórios protegidos, testa credenciais locais | 4625 / Access Denied agregado $\rightarrow$ plantio preventivo em zona aprovada |
| Atacante ou agente autônomo (LLM-agent) com cópia/credencial | clona, vasculha histórico, explora URL/API vazada | hit de callback + engajamento stateful em 2 camadas |
| Atacante com admin local no host | desliga auditoria, mata agente, apaga SACL | 4719/4907, heartbeat ausente, lacuna de log |
| Scanner automatizado / indexador / antivírus | abre arquivos em massa ou varre endpoints públicos | alarme de baixa severidade (host) / filtro Tier 1 (callback) |

Fora do modelo: atacante com controle do control plane, com a chave de assinatura do host, ou com capacidade de reescrever o binário do agente e o log de eventos antes do envio. Nesses casos a confiança acabou e o alarme não é confiável — isso é assumido.

##### 3.2 Fronteiras de confiança

1. **Host enrolado** — não confiável. Produz eventos; não decide severidade.
2. **Agente** — semi-confiável. Roda elevado, assina o que envia. Se o host é comprometido com admin, o agente é comprometido junto.
3. **Canal agente $\rightarrow$ coletor** — autenticado e assinado; nunca texto claro fora de loopback.
4. **Control plane / SQLite** — confiável. Guarda inventário, zonas aprovadas, sessões e alarmes. Vazamento do banco invalida as iscas (os caminhos ficam conhecidos), por isso o banco é protegido por ACL e nunca versionado.
5. **Modelo de planejamento e simulação** — não confiável. Recebe digest redigido e devolve proposta ou payload HTTP estruturado; nada do que ele escreve é executado ou aceito sem validação determinística.
6. **Conteúdo do repositório** — não confiável. Nomes e docs podem conter instruções maliciosas; ver §7.3.
7. **Entrada HTTP de callback (adversário externo)** — hostil. Headers, query strings e corpos de requisição são tratados estritamente como dados não confiáveis, isolados em blocos delimitados e sem acesso a ferramentas ou filesystem.

##### 3.3 Matriz de detecção

| Ação do adversário | Telemetria | Resultado |
| :--- | :--- | :--- |
| Sondagem repetida ou Access Denied em pastas vigiadas | 4625, 4656/4663 (Access Denied) ou EACCES agregado | gatilho `recon` $\rightarrow$ plantio preventivo em zona aprovada |
| Lê ou copia isca no host | 4663, máscara `ReadData` | alarme `file` (média/alta) + gatilho de expansão lateral |
| Abre com handle já existente antes do SACL | nenhum | **ponto cego**: só vale a partir do plantio |
| Escreve na isca | 4663, `WriteData` | alarme `tamper`, alta |
| Apaga ou renomeia a isca | 4663 `Delete` + 4660 | alarme `tamper`, alta |
| Altera conteúdo mantendo o arquivo | hash divergente no `verify` | alarme `tamper`, alta |
| Copia isca para outro host e explora a URL/credencial | hit HTTP no `CallbackServer` | alarme `callback` (alta) + sessão interativa (Tier 1/Tier 2) |
| Clona repositório com isca commitada e só lê offline | nenhum até usar a URL | cego por desenho, documentado |
| Backup/VSS lê volume | nenhum evento de arquivo | **ponto cego**: fora do alcance de 4663 |
| Desliga auditoria de File System / GPO sobrescreve | 4719, 4907, drift em `auditpol` | alarme `blind`, alta |
| Mata o agente | heartbeat ausente | alarme `blind` |
| Trunca ou sobrescreve o log Security | lacuna de `EventRecordID` | alarme `blind` |
| Descobre o padrão da isca e apaga todas | muitos eventos de delete | enxurrada de alarmes `tamper` |

Regra de ouro: **silêncio não é ausência de ataque**. Todo estado "sem evento" precisa ser explicado por heartbeat, política de auditoria e SACL presentes.

##### 3.4 Pontos cegos assumidos

* 4663 só existe a partir do momento em que o SACL está aplicado.
* A antecipação por sinais de reconhecimento depende da auditoria nativa de falha de logon (`4625`) ou falha de acesso a objeto estar ativa no host.
* Leitura via snapshot VSS ou backup de volume pode não gerar evento de arquivo.
* Acesso por outro sistema de arquivos (SMB de outro host, WSL com caminho distinto) pode produzir `ObjectName` que não casa com o inventário; ver §10.5.
* Antivírus, indexador e backup geram ruído; mitigado por denylist, não por supressão total.

---

#### 4. Arquitetura

##### 4.1 Componentes

| Componente | Responsabilidade | Onde roda |
| :--- | :--- | :--- |
| `honeywire enroll` | enrolla raiz de repositório, hosts e zonas pré-aprovadas | control plane |
| `MapAdapter` | chama `codebase-memory-mcp` cli, monta digest redigido | control plane |
| `PlacementPlanner` | cliente OpenAI-compatível + gerador por regra (estático e reativo) | control plane |
| `Validator` | regras determinísticas sobre propostas e limites de zona | control plane |
| `Approval` | CLI e página local; registra decisão por item e por zona | control plane |
| `Planter` | grava arquivo novo, calcula hash, define TTL, grava inventário | control plane |
| `Collector` | recebe eventos assinados (toque, blind, recon), deduplica, grava alarme | control plane |
| `AdaptiveEngine` | correlaciona sinais de recon e toques iniciais para disparar replantio | control plane |
| `CallbackServer` | roteia `/t/<id>` e subdomínios entre Tier 1 (filtro/cache) e Tier 2 | control plane (ou borda) |
| `DeceptionResponder` | gerencia sessões HTTP falsas com histórico completo e LLM contextual | control plane (ou borda) |
| `HostAgent` | aplica SACL, lê logs (toque, tamper, blind e recon agregado), assina e envia | host enrolado |
| `Console` | HTML de aprovação, zonas, sessões de engajamento e alarmes | control plane, loopback |
| `Doctor / Selftest` | prova que a detecção e o ciclo adaptativo funcionam | ambos |

##### 4.2 Topologias suportadas

**A. Tudo no mesmo host (padrão da primeira versão).** Control plane escuta em `127.0.0.1`; agente na mesma máquina; sem TLS; autenticação por chave de host mesmo assim. Menor atrito, mesma semântica de dados.

**B. Control plane central.** Coletor e `CallbackServer` em outra máquina ou borda isolada, TLS com CA própria e certificado fixado (pin), ingestão autenticada. O agente **nunca** abre o SQLite; só fala HTTP. O schema e o payload são idênticos aos da topologia A, portanto a troca é só configuração.

##### 4.3 Fluxo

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
  plant --> inventory[(SQLite)]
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
  doctor[Doctor/Selftest] -.-> inventory
  doctor -.-> agent
```

##### 4.4 Stack

Python 3.12, biblioteca padrão no runtime (`sqlite3`, `http.server`, `urllib.request`, `hmac`, `secrets`, `ssl`, `ctypes`, `xml.etree`). Empacotamento em `pyproject.toml` com entry point `honeywire`. Dependências de desenvolvimento permitidas (`pytest`), nenhuma dependência obrigatória em produção. Windows é a plataforma alvo da primeira versão; o núcleo (digest, planejador, motor adaptativo, validador, inventário, coletor, simulador de callback, CLI) é portável, e só o `HostAgent` tem implementação por sistema.

---

#### 5. Modelo de dados

SQLite em WAL, um arquivo no control plane, fora da raiz enrolada. ACL restrita ao usuário do serviço. `PRAGMA user_version` para migrações versionadas, aplicadas na abertura.

```sql
CREATE TABLE systems (
  id            TEXT PRIMARY KEY,           -- uuid
  root          TEXT NOT NULL UNIQUE,       -- caminho absoluto canônico
  name          TEXT NOT NULL,
  state         TEXT NOT NULL,              -- enrolled | paused | removed
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE hosts (
  id              TEXT PRIMARY KEY,
  hostname        TEXT NOT NULL,
  os              TEXT NOT NULL,              -- windows | linux
  agent_version   TEXT,
  key_fingerprint TEXT NOT NULL,
  enrolled_at     TEXT NOT NULL,
  last_seen_at    TEXT,
  audit_state     TEXT,                       -- json: política observada
  state           TEXT NOT NULL               -- enrolled | blind | removed
);

CREATE TABLE system_hosts (
  system_id TEXT NOT NULL REFERENCES systems(id),
  host_id   TEXT NOT NULL REFERENCES hosts(id),
  PRIMARY KEY (system_id, host_id)
);

CREATE TABLE digests (
  id           TEXT PRIMARY KEY,
  system_id    TEXT NOT NULL REFERENCES systems(id),
  content_hash TEXT NOT NULL,               -- sha256 do json canônico
  payload_json TEXT NOT NULL,               -- digest redigido, sem segredo
  created_at   TEXT NOT NULL
);

CREATE TABLE approved_zones (
  id                  TEXT PRIMARY KEY,
  system_id           TEXT NOT NULL REFERENCES systems(id),
  host_id             TEXT NOT NULL REFERENCES hosts(id),
  path_prefix         TEXT NOT NULL,        -- diretório sandbox pré-autorizado
  max_tokens          INTEGER NOT NULL,     -- teto de iscas ativas na zona
  ttl_seconds         INTEGER NOT NULL,     -- expiração automática de iscas dinâmicas
  cooldown_seconds    INTEGER NOT NULL,     -- intervalo mínimo entre plantios reativos
  token_budget_hourly INTEGER NOT NULL,     -- teto de tokens LLM por hora para esta zona
  state               TEXT NOT NULL,        -- active | paused | removed
  approved_by         TEXT NOT NULL,
  approved_at         TEXT NOT NULL,
  UNIQUE (system_id, host_id, path_prefix)
);

CREATE TABLE proposals (
  id             TEXT PRIMARY KEY,
  system_id      TEXT NOT NULL REFERENCES systems(id),
  digest_id      TEXT REFERENCES digests(id),
  zone_id        TEXT REFERENCES approved_zones(id),
  source         TEXT NOT NULL,              -- model | rules | adaptive
  trigger_reason TEXT,                       -- static | recon | lateral
  model_name     TEXT,
  prompt_version TEXT NOT NULL,
  payload_json   TEXT NOT NULL,              -- lista validada de placements
  raw_response   TEXT,                       -- resposta bruta do modelo
  state          TEXT NOT NULL,              -- draft | approved | rejected | planted
  decided_by     TEXT,
  decided_at     TEXT,
  created_at     TEXT NOT NULL
);

CREATE TABLE tokens (
  id            TEXT PRIMARY KEY,           -- 128 bits, base32, sem prefixo fixo
  system_id     TEXT NOT NULL REFERENCES systems(id),
  host_id       TEXT REFERENCES hosts(id),
  zone_id       TEXT REFERENCES approved_zones(id),
  origin        TEXT NOT NULL,              -- static | recon_triggered | lateral_triggered
  kind          TEXT NOT NULL,              -- local | decoy | runtime_copy
  path          TEXT NOT NULL,
  sha256        TEXT NOT NULL,              -- hash do conteúdo plantado
  style         TEXT NOT NULL,              -- env | config | doc | ci | k8s | home
  secret_hmac   TEXT NOT NULL,              -- HMAC do segredo, nunca o segredo
  callback_host TEXT,                       -- <id>.<dominio> quando houver URL
  state         TEXT NOT NULL,              -- planted | tampered | missing | expired | removed
  planted_at    TEXT NOT NULL,
  expires_at    TEXT,                       -- preenchido para iscas dinâmicas
  verified_at   TEXT,
  removed_at    TEXT,
  UNIQUE (path, host_id)
);

CREATE TABLE callback_sessions (
  id           TEXT PRIMARY KEY,
  token_id     TEXT NOT NULL REFERENCES tokens(id),
  remote_addr  TEXT NOT NULL,
  tier         TEXT NOT NULL,               -- tier1_static | tier2_llm
  turn_count   INTEGER NOT NULL DEFAULT 0,
  tokens_used  INTEGER NOT NULL DEFAULT 0,
  history_json TEXT NOT NULL,               -- histórico completo de turnos da sessão
  created_at   TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  closed_at    TEXT
);
CREATE INDEX sessions_token ON callback_sessions(token_id, remote_addr);

CREATE TABLE alarms (
  id            TEXT PRIMARY KEY,
  token_id      TEXT REFERENCES tokens(id),
  host_id       TEXT REFERENCES hosts(id),
  session_id    TEXT REFERENCES callback_sessions(id),
  origin        TEXT NOT NULL,              -- file | callback | blind | recon | selftest
  severity      TEXT NOT NULL,              -- low | medium | high
  kind          TEXT NOT NULL,              -- read | write | delete | tamper | blind | hit | recon_burst
  user_sid      TEXT,
  user_name     TEXT,
  process_name  TEXT,
  process_id    INTEGER,
  access_mask   TEXT,
  object_name   TEXT,
  event_record  INTEGER,
  remote_addr   TEXT,
  user_agent    TEXT,
  dedupe_key    TEXT NOT NULL,
  raw_json      TEXT,
  occurred_at   TEXT NOT NULL,
  received_at   TEXT NOT NULL,
  state         TEXT NOT NULL               -- new | acknowledged | closed
);
CREATE INDEX alarms_dedupe ON alarms(dedupe_key, occurred_at);
CREATE INDEX alarms_token  ON alarms(token_id, occurred_at);

CREATE TABLE agent_heartbeats (
  host_id     TEXT NOT NULL REFERENCES hosts(id),
  sent_at     TEXT NOT NULL,
  state_json  TEXT NOT NULL,
  PRIMARY KEY (host_id, sent_at)
);

CREATE TABLE audit_log (             -- quem fez o quê, sempre append-only
  id         TEXT PRIMARY KEY,
  actor      TEXT NOT NULL,          -- local\usuario | system
  action     TEXT NOT NULL,          -- enroll | approve | approve_zone | reject | plant | verify | expire | remove | ack
  object     TEXT NOT NULL,
  detail     TEXT,
  at         TEXT NOT NULL
);
```

Regras de dados:
* Caminho sempre canônico, absoluto, com caixa normalizada no Windows, sem `..`, sem symlink/reparse point não resolvido.
* `tokens.secret_hmac` permite verificar um hit de callback sem guardar o segredo.
* `proposals.raw_response` e `callback_sessions.history_json` são guardados para auditoria e reprodução; nunca são executados.
* Nada de chave de API, segredo de webhook ou chave de host em texto claro: DPAPI no Windows (`CryptProtectData`) ou variável de ambiente/arquivo com ACL restrita.

---

#### 6. Design dos tokens

Formato, classes, anti-descoberta e secret scanning estão no contrato Validator e Planter (§7).

##### 6.1 Classes

Ver contrato Validator e Planter (§7): `local` e `runtime_copy` só em caminho ignorado pelo git; `decoy` só em caminho versionável e só no plantio estático.

##### 6.2 Formato e segredo

Ver contrato Validator e Planter (§7): id de 128 bits em base32 Crockford, sem prefixo; segredo gerado na máquina e guardado só como HMAC.

##### 6.3 Anti-descoberta

Ver contrato Validator e Planter (§7): no máximo 1 token por basename, 2 por diretório e 15 por repositório, contando iscas dinâmicas ativas.

##### 6.4 Conteúdo e secret scanning

Ver contrato Validator e Planter (§7): `decoy` só em `doc`, `ci`, `k8s` ou `config`, nunca em formato que o secret scanning do Git reconhece.

---

#### 7. Mapa e planejamento

Quatro contratos. §6, §7.1–§7.5 e §9 apontam para cá e não repetem a regra. Não existe §7.2.2: o modo simulação é o contrato DeceptionResponder, que era o item 2 de §7.2.

```mermaid
flowchart LR
  cli[codebaseMemoryCli] --> mapAdapter[MapAdapter]
  mapAdapter --> digest[MapDigest]
  digest --> placement[PlacementPlanner]
  digest --> rules[RulePlanner]
  placement --> validator[Validator]
  rules --> validator
  validator --> planter[Planter]
  digest --> responder[DeceptionResponder]
  httpServer[CallbackServer] --> responder
```

##### Contrato — MapAdapter

Dono do `MapDigest`. Chama a CLI do codebase-memory-mcp com o daemon já no ar (`get_architecture`, `search_code`, `trace_path` em `topology` e `run`, `check_index_coverage`). Não altera esse projeto.

O digest leva árvore (sem `.git`, `node_modules`, vendored, lockfiles), linguagens e hotspots, configs, env, CI, Docker, Kubernetes e docs, rotas e serviços, e a cobertura do índice. Caminho sem cobertura vira buraco e não recebe plantio.

Antes de gravar `digests.payload_json` ou enviar a qualquer modelo: raiz vira `<repo>`, usuário vira `<user>`, IP vira `<host>`. Sem valor de segredo, sem conteúdo de `.env`, sem trecho de código. O mesmo objeto alimenta o planejador e o respondedor.

##### Contrato — PlacementPlanner e RulePlanner

Um cliente só: `POST {base}/chat/completions`, com `MODEL_BASE_URL`, `MODEL_NAME` e `MODEL_API_KEY` opcional. Serve API hospedada e servidor local (Ollama em `http://127.0.0.1:11434/v1`).

Planejamento: `temperature: 0`, sem streaming, timeout de 60 s, 2 tentativas com backoff. Entrada é o digest mais, se houver, gatilho `recon` ou `lateral` (diretório alvo e zona aprovada). Saída esperada: lista `{ path, style, suggested_name, reason }`. `suggested_name` e `reason` são texto para o operador, nunca caminho nem comando. O modelo não emite id, segredo nem URL.

`RulePlanner` assume quando não há API, a resposta é inválida, ou `token_budget_hourly` da zona acabou. Nomes genéricos a partir do digest e da zona (`.env.backup`, `config/payments.local.json`, `deploy/k8s/values.local.yaml`). Origem em `proposals.source` (`model` ou `rules`). Sem `response_format`, o parser aceita JSON em bloco de código e falha fechado.

##### Contrato — DeceptionResponder

Função chamada pelo servidor HTTP (CallbackServer, §13). Este contrato não inclui roteamento, Tier 1, cache nem o alarme: isso continua em §13.

Entrada: `MapDigest` do sistema, `history_json` completo da `callback_session`, e a requisição atual. Digest e requisição (headers, query, corpo) entram só dentro de `<UNTRUSTED_INPUT>`. Sem tool-use, shell, rede ou filesystem. O prompt pede só fidelidade à arquitetura e consistência do histórico, para a resposta não recusar exploração legítima do ponto de vista do atacante e denunciar a isca.

Chamada: `temperature: 0.2`, sem streaming, timeout de 10 s. Saída: `{ status_code, content_type, headers, body }`, validada antes de virar HTTP. Atraso ou JSON inválido devolve fallback determinístico na hora. Teto de turnos e de tokens por hora é do roteador (§13); esgotado o orçamento, o roteador não chama esta função.

##### Contrato — Validator e Planter

O validador rejeita o item, não a proposta inteira:

* caminho relativo, normalizado, dentro da raiz, sem symlink nem reparse point;
* `style` na allowlist; basename único; no máximo 2 por pasta e 15 por repo, contando iscas dinâmicas ativas;
* arquivo inexistente; fora de `.git`, lockfile, binário, `node_modules` e denylist; coberto pelo índice;
* nome sugerido sem cara de segredo real;
* `local` e `runtime_copy` só em caminho ignorado pelo git; `decoy` só em caminho versionável e em formato que o secret scanning do Git ignora (`doc`, `ci`, `k8s`, `config`), nunca chave no formato AWS, Stripe ou GitHub;
* se o gatilho não é `static`: `kind` é `local` ou `runtime_copy`, caminho contido numa `approved_zone` ativa, dentro de `max_tokens` e fora do `cooldown_seconds`.

O plantador gera o id (128 bits via `secrets.token_bytes`, base32 Crockford, 26 caracteres, sem prefixo) e o segredo (`secrets.token_urlsafe(32)`), guardado só como HMAC. Grava `state = planting`, cria o arquivo com `O_CREAT | O_EXCL` e modo restrito, sem atributo hidden/system, depois o hash e `expires_at` quando a origem não é estática. Falha no meio fica para o `verify` seguinte. SACL é passo do agente (§10.3), chamado depois da criação, não regra deste validador.

`verify` percorre o inventário: TTL vencido com hash íntegro remove e marca `expired`; hash igual atualiza `verified_at`; hash diferente vira `tampered`; arquivo ausente vira `missing`. Remoção e `--force` ficam em §9.3.

##### Fora deste recorte

Aprovação (§8), agente Windows (§10), coletor (§12) e o servidor de callback (§13) não mudam de dono. O diagrama de §4.3 permanece; estes contratos só nomeiam as arestas que ele já desenha.

##### 7.1 Adaptador

Ver contrato MapAdapter (§7). A única saída é o `MapDigest` redigido.

##### 7.2 Contrato do modelo

Não existe §7.2.2. O modo planejamento está no contrato PlacementPlanner e RulePlanner; o modo simulação, antigo item 2 desta seção, está no contrato DeceptionResponder. Sem `response_format`, o parser aceita JSON em bloco de código e falha fechado.

##### 7.3 Prompt injection

Ver contrato DeceptionResponder (§7): digest e requisição HTTP entram só em `<UNTRUSTED_INPUT>`, sem ferramentas nem filesystem.

##### 7.4 Validador determinístico

Ver contrato Validator e Planter (§7). Qualquer falha rejeita o item, não a proposta inteira.

##### 7.5 Fallback por regra

Ver contrato PlacementPlanner e RulePlanner (§7). Sem API, com resposta inválida ou com `token_budget_hourly` esgotado, `proposals.source` fica `rules`.

---

#### 8. Aprovação

* **CLI (`review`):** `honeywire review` mostra cada proposta estática com caminho, estilo, motivo e a justificativa do validador; decisão por item (`approve`, `reject`, `skip`).
* **Aprovação de Zonas (`approve --zone`):** `honeywire zone add` permite pré-autorizar diretórios-sandbox não versionados (`approved_zones`) onde o `AdaptiveEngine` tem autonomia para plantar iscas `local` e `runtime_copy` em tempo real diante de sinais de reconhecimento ou toque inicial, sujeito a cota máxima, *cooldown*, TTL e teto de custo. Iscas `decoy` (versionadas no Git) nunca entram em zonas automáticas e sempre exigem aprovação item a item.
* **Página local:** HTML servido em `127.0.0.1` com token de sessão aleatório na URL, cookie `HttpOnly + SameSite=Strict`, checagem de `Origin/CSRF` em todo `POST`, sem bind em `0.0.0.0`.
* Toda decisão (por item ou por zona) grava em `audit_log` com ator, hora e payload/parâmetros aprovados.
* Nada é plantado sem estado `approved` ou sem cobertura de uma `approved_zone` ativa.

---

#### 9. Ciclo de vida da isca

Plantio, verificação e expiração estão no contrato Validator e Planter (§7). Remoção e `--force` continuam em §9.3.

##### 9.1 Plantio

Ver contrato Validator e Planter (§7). A SACL não é deste plantio: o agente aplica depois da criação (§10.3).

##### 9.2 Verificação e expiração

Ver contrato Validator e Planter (§7): `verify` expira por TTL com hash íntegro, atualiza `verified_at`, ou marca `tampered` e `missing`.

##### 9.3 Remoção

* Apaga apenas arquivos do inventário cujo hash ainda bate; hash divergente exige confirmação explícita (`--force`) e registra auditoria.
* Remove a SACL e marca `state = removed`.
* Deixa claro no relatório: apagar o arquivo não apaga clone, histórico do git nem backup.

##### 9.4 Cópias de runtime

Ver contrato Validator e Planter (§7): `runtime_copy` é arquivo novo, no caminho ignorado pelo git, com hash e registro próprios.

---

#### 10. Agente Windows

##### 10.1 Pré-requisitos e privilégios

* Processo elevado com `SeSecurityPrivilege` (necessário para escrever SACL e ler o log Security).
* Instalado em `%ProgramFiles%\Honeywire\`, com ACL que impede escrita por usuário comum; verificação de integridade do próprio binário no start.
* Modo de execução suportado: processo elevado manual **ou** tarefa agendada no boot com privilégio máximo. Sem serviço instalado na primeira versão: entre o boot e o start existe uma janela cega, que aparece na consola como `blind`.

##### 10.2 Política de auditoria

* Habilita a subcategoria **File System** por GUID `{0CCE921D-69AE-11D9-BED3-505054503030}` (nome é localizado; GUID não), somente se ainda estiver desligada, e avisa que é mudança da máquina.
* Grava o estado observado em `hosts.audit_state` e recheca a cada ciclo: GPO de domínio pode sobrescrever a política local no próximo `gpupdate`/boot.
* Monitora `4719` (política de auditoria alterada) e `4907` (configuração de auditoria de objeto alterada) e transforma em alarme `blind`.
* Avisa no `doctor` quando a política efetiva vem de GPO e não pode ser garantida localmente.

##### 10.3 SACL

A SACL é do agente, não do Validator nem do Planter (§7). O Planter cria o arquivo e só então chama o agente.

* Só no arquivo isca: ACE de auditoria de sucesso para `Everyone` com máscara mínima `ReadData` (`0x1`) | `WriteData` (`0x2`) | `Delete` (`0x10000`) — não `FA`, para não afogar o log com abertura de atributos por antivírus.
* Implementação via `ctypes` $\rightarrow$ `SetEntriesInAclW` + `SetNamedSecurityInfoW` (`SACL_SECURITY_INFORMATION`); a biblioteca padrão não expõe isso diretamente.
* Confirma depois da escrita lendo o SACL de volta; falha vira erro de plantio, não aviso silencioso.
* SACL ausente ou diferente vira alarme `blind`. Em `expired` e `removed`, o agente retira a SACL; quem apaga o arquivo é o `verify` (§7) ou a remoção (§9.3).

##### 10.4 Leitura do log

* `wevtutil qe Security "/q:*[System[(EventID=4663 or EventID=4660 or EventID=4719 or EventID=4907 or EventID=4625 or EventID=4656)]]"` com `/f:xml`, paginado, ordenado por `EventRecordID`.
* Marcador (*bookmark*) do último `EventRecordID` persistido; se o próximo lote começa depois de um salto, registra lacuna e emite alarme `blind` (log rotacionado).
* Alternativa sem subprocesso: `EvtSubscribe`/`EvtNext` via `ctypes`, com o mesmo parser. O parser é o mesmo nos dois modos.
* Filtro primário:
  * eventos de sucesso em `4663`/`4660`: `ObjectName` normalizado contra o inventário do host;
  * eventos de falha de logon (`4625`) ou falha de acesso (`Access Denied` / `0xC0000022` em `4656`/`4663`) restritos às raízes enroladas: encaminhados para agregação local de reconhecimento (§10.6).
* Sem leitura de conteúdo de arquivo em nenhum momento.

##### 10.5 Normalização de caminho

`ObjectName` chega em formatos diferentes; todos precisam casar com o inventário:
* `\Device\HarddiskVolumeN\...` $\rightarrow$ letra de unidade via `QueryDosDevice`;
* UNC (`\\host\share\...`) para acesso por rede;
* nome 8.3, caixa mista, barras invertidas duplicadas;
* streams alternativos (`arquivo:stream`);
* caminho com symlink/reparse point resolvido para o alvo real;
* prefixos `\\?\` e `\??\`.

##### 10.6 Triagem e agregação no host

* Denylist configurável de processos (Defender, Windows Search, backup) grava alarme em severidade baixa, nunca suprime.
* Evento com `ProcessName` vazio ou PID de sistema vira severidade baixa com nota.
* Deduplicação local por `token + processo + máscara` em janela curta para não reenviar o mesmo handle repetidamente.
* **Agregação de reconhecimento (`recon`):** falhas de acesso (`Access Denied`) ou de logon (`4625`) são agrupadas localmente por `usuário + processo + diretório-pai`; o agente só emite um evento resumido para `/v1/ingest/recon` quando ocorrem $\ge 3$ falhas em uma janela de 30 s, evitando inundar o coletor.

##### 10.7 Heartbeat e estado

* Heartbeat a cada 30 s com versão do agente, política de auditoria, contagem de tokens com SACL e hora local.
* Coletor marca host como `blind` após 3 heartbeats perdidos e emite alarme.
* Hora do evento e hora do coletor vão juntas; divergência acima de 5 min é anotada.

##### 10.8 `doctor`

Checa e reporta, com exit code:
1. elevação e `SeSecurityPrivilege`;
2. subcategoria File System ligada e origem da política;
3. SACL presente em todos os tokens do host;
4. log Security legível, tamanho e espaço livre;
5. coletor alcançável e TLS válido;
6. relógio sincronizado;
7. agente com heartbeat recente;
8. hash dos tokens conferindo.

##### 10.9 `selftest`

Planta isca temporária em diretório temporário, provoca leitura controlada por um processo conhecido, espera o alarme chegar ao coletor, valida o payload e remove tudo, marcando os alarmes como `selftest`. É o único jeito de saber que o caminho inteiro funciona antes de um incidente. Deve ser o gate de instalação e rodar após cada upgrade.

---

#### 11. Agente Linux

Mesma interface e mesmo payload:
* regra `auditd` por caminho (`-p rwxa`), chave única por token, com `auid`/`uid`, `comm`, `exe`, `pid`;
* monitoramento de falhas `EACCES`/`EPERM` nas raízes enroladas com a mesma agregação local ($\ge 3$ falhas em 30 s) para emissão de sinais `recon`;
* leitura de `/var/log/audit/audit.log` com marcador de posição e detecção de rotação;
* `inotify` apenas como reserva, sem processo no evento;
* `doctor` equivalente, incluindo presença da regra e reinício do `auditd`;
* limitação declarada: sem `auditd` não há processo, só caminho.

---

#### 12. Coletor e barramento de alarmes

##### 12.1 Endpoints

| Rota | Método | Uso |
| :--- | :--- | :--- |
| `/v1/enroll` | `POST` | troca código de uso único por chave de host |
| `/v1/ingest/file` | `POST` | lote de eventos 4663/4660/4719/4907 (dispara expansão lateral) |
| `/v1/ingest/recon` | `POST` | lote de sinais agregados de reconhecimento (dispara plantio preventivo) |
| `/v1/ingest/callback` | `POST` | hit de URL (uso interno/fallback) |
| `/v1/heartbeat` | `POST` | estado do agente |
| `/t/<id>` e `/t/<id>/*` | `GET, POST, PUT, DELETE, PATCH` | endpoint público da isca (roteado pelo `CallbackServer`) |
| `/` | `GET` | consola local (loopback, sessão) |

##### 12.2 Autenticação e integridade

* Enrolamento com código de uso único, curto e expirável; gera chave por host.
* Cada requisição do agente leva `host_id`, `timestamp`, `nonce`, `body_sha256` e `signature = HMAC-SHA256(chave_do_host, canonical_request)`.
* Coletor rejeita host desconhecido, timestamp fora de $\pm 5\text{ min}$, nonce repetido e hash divergente. Resultado: alarme forjado e replay não passam.
* TLS obrigatório fora de loopback, com CA própria e certificado fixado no agente.
* Rate limit por host e por IP; corpo limitado a 256 KB.

##### 12.3 Deduplicação, severidade e gatilho adaptativo

* Chave de deduplicação: `token_id + host_id + process_id + kind + origin` em janela de 60 s (para `recon`, `host_id + user_sid + directory + origin` em janela de 300 s).
* Severidade: `recon_burst` = baixa/média (não aciona webhook por padrão, alimenta `AdaptiveEngine`); `read` por usuário comum = média; `write`/`delete`/`tamper` = alta; `callback` = alta; processo em denylist ou `SYSTEM` = baixa; `blind` = alta.
* Quando um evento `recon_burst` ou o primeiro `read` em uma isca chega ao coletor, o `AdaptiveEngine` é acionado de forma assíncrona para solicitar novas iscas ao `PlacementPlanner` nas `approved_zones` relacionadas.
* O mesmo JSON vai para a consola e para o webhook opcional (retry com backoff, assinado, sem segredo no corpo).

##### 12.4 Persistência

`ThreadingHTTPServer`, fila única de escrita em SQLite (WAL) para evitar lock sob concorrência. Nenhum evento é descartado por erro de escrita: falha vira retry com limite e, se persistir, alarme local de saúde do coletor.

---

#### 13. Callback e Engajamento Híbrido

Roteamento, Tier 1, cache, alarme `callback` e o teto de turnos e de `token_budget_hourly` são deste servidor. O `DeceptionResponder` (§7) é só a função que a Camada 2 chama. Esgotado o orçamento, o roteador não a chama.

* **Objetivo:** cobrir o caso em que a isca sai da máquina e o agente local não vê nada, transformando a tentativa de uso da credencial/URL em inteligência acionável sobre as TTPs do adversário.
* **Registro garantido:** todo hit gera alarme `callback` na tabela `alarms` com IP, User-Agent, método, caminho, parâmetros e horário, vinculado a uma `callback_session`.
* **Arquitetura híbrida em duas camadas:**
  1. **Camada 1 — Filtro Determinístico e Cache (Tier 1):**
     * Avalia assinaturas de scanners genéricos, crawlers, *link previews* (e-mail/chat) e requisições sem o segredo válido da isca.
     * Consulta o **cache de respostas** por `(token_id, método, caminho, hash_payload)`. Se houver resposta anterior idêntica, devolve-a imediatamente ($< 250\text{ ms}$) sem chamar a LLM.
     * Para tráfego de varredura não autenticado ou previews de link, devolve resposta estática barata (`204 No Content` com `no-store` ou `401 Unauthorized` padrão) e anota o rótulo (`scanner`, `preview`), **nunca suprimindo** o alarme. Essa camada protege contra ataques de *Denial of Wallet* (DoW).
  2. **Camada 2 — Simulador de API Stateful com LLM (Tier 2):**
     * Acionada quando a requisição traz credenciais/identificadores válidos da isca ou demonstra exploração direcionada (como agentes autônomos ou operadores manuais).
     * O servidor chama o `DeceptionResponder` (§7) com o `MapDigest` e o histórico completo da `callback_session`. A função devolve o JSON; quem serializa o HTTP, grava o cache e o alarme é este servidor.
     * Cada turno é salvo no cache e em `callback_sessions.history_json`.
* **Orçamento e Fail-Safe:** cada sessão e cada zona possuem teto configurável de turnos e tokens por hora (`token_budget_hourly`). Atingido o limite, o roteador não chama o `DeceptionResponder` e responde com a Camada 1. Falha ou timeout da função, quando ela chegou a ser chamada, também caem na Camada 1, sem interromper a coleta de alarmes.
* Variante DNS (`<id>.<dominio>` resolvido sem HTTP) pode ser adicionada depois, com o mesmo registro de alarme.

---

#### 14. CLI e API

```text
honeywire init                       # cria banco, config, diretórios
honeywire enroll --root PATH --host HOST_ID
honeywire zone add --system ID --path PATH [--max-tokens N] [--ttl 24h]
honeywire zone list [--system ID]
honeywire map --system ID            # digest + cobertura
honeywire propose --system ID [--model|--rules] [--limit N]
honeywire review [--system ID]       # interativo; --json, --yes, --dry-run
honeywire plant [--proposal ID] [--dry-run]
honeywire verify [--system ID] [--fix-sacl]
honeywire remove --token ID [--force]
honeywire sessions [--token ID] [--json]
honeywire serve [--port 8787]        # consola + coletor + callback
honeywire agent enroll --collector URL --code X
honeywire agent run [--once]
honeywire doctor [--json]
honeywire selftest [--json]
honeywire status [--json]
honeywire export --format json|csv    # inventário, sessões e alarmes
```

Convenções:
* saída legível por padrão, `--json` para automação;
* exit codes: `0` ok, `1` erro de uso, `2` falha de verificação/doctor, `3` operação recusada por política (caminho, arquivo existente, fora de zona aprovada, falta de aprovação);
* `--dry-run` obrigatório em qualquer comando que escreva;
* config em `%ProgramData%\honeywire\config.toml` (Windows) ou `/etc/honeywire/config.toml`, nunca na raiz do repositório;
* logs estruturados em JSON, rotação local, sem segredo.

---

#### 15. Segurança da própria ferramenta

* Banco, config e chaves com ACL restrita; DPAPI para segredo em repouso no Windows.
* Consola só em loopback; qualquer bind externo exige TLS + autenticação explícita.
* Nenhuma rota de consola aceita `GET` que altera estado; CSRF em todo `POST`.
* Modelo hospedado recebe apenas `MapDigest` redigido; opção de proibir rede por configuração (usando modelos locais via Ollama).
* Delimitação estrita de entradas não confiáveis (digest e requisições HTTP de atacantes), sem acesso da LLM a ferramentas ou filesystem, e teto de tokens por hora contra *Denial of Wallet*.
* Assinatura de código no binário e no instalador; instruções de exclusão de AV documentadas (o produto escreve arquivos e mexe em SACL — heurística vai disparar).
* Dependências de runtime zero; dev travadas por hash.
* Log de auditoria da própria ferramenta não é editável pela CLI; só append.

---

#### 16. Operação

* **Instalação**: `pipx install .` ou venv dedicada; `honeywire init`; enrolar host; `doctor`; `selftest`; definir `approved_zones` (se usar modo adaptativo); só então plantio real.
* **Backup**: `sqlite3 .backup` diário + export do inventário; restaurar e rodar `verify` antes de confiar.
* **Upgrade**: migração de schema na abertura, `verify` e `selftest` depois.
* **Desinstalação**: remover tokens do inventário, remover SACL, remover tarefa agendada, opcionalmente reverter a política de auditoria (com aviso de que isso reduz visibilidade de outros controles).
* **Runbook de alarme**: confirmar host e processo; inspecionar `callback_sessions` caso haja engajamento externo; preservar evidência (não apagar a isca antes de exportar); verificar se o processo é denylist; escalar; só então conter. Alarme `blind` é tratado como incidente, não como ruído.
* **Métricas**: tempo até o alarme ($p_{95} < 10\text{ s}$ em loopback), cobertura de heartbeat, tokens com SACL, lacunas de log, hits de callback por semana, turnos médios de engajamento Tier 2 e taxa de cache hit Tier 1.

---

#### 17. Privacidade, legal e retenção

* Nome de usuário e caminho de processo são dados pessoais (LGPD/GDPR): coletar o mínimo, com finalidade declarada e base legal definida pela organização.
* Retenção padrão de alarmes e históricos de sessão de callback: 90 dias, configurável; exportação e expurgo auditados.
* Aviso aos usuários dos hosts e, quando aplicável, participação do jurídico e do comitê/works council antes do plantio.
* Nunca capturar conteúdo de arquivo, teclado, tela ou credencial real.
* Acesso à consola restrito ao operador; toda leitura de alarme ou sessão de outra pessoa fica registrada.
* Isca em repositório público deve ser tratada como sinal público: avaliar exposição do domínio do coletor e do nome do produto.

---

#### 18. Testes

##### 18.1 Unitários

* digest de árvore fixture não contém valor de `.env` nem trecho de código;
* validador rejeita caminho absoluto, `..`, `.git`, arquivo existente, basename repetido, extensão fora da allowlist, item acima do limite e plantio autônomo fora de `approved_zone`;
* parser de 4663/4625 extrai usuário, SID, processo, PID, máscara e caminho de fixtures com: `\Device\HarddiskVolumeN`, UNC, 8.3, caixa mista, `ProcessName` vazio, XML UTF-16;
* agregador de reconhecimento emite evento apenas após atingir o limiar ($\ge 3$ falhas em 30 s);
* normalização de caminho cobre `\\?\`, `\??\`, ADS, barras duplicadas e symlink;
* parser de 4660/4719/4907;
* dedupe de dois eventos iguais na janela vira um alarme;
* HMAC de ingestão aceita o correto e rejeita replay, relógio velho e corpo alterado;
* roteador de callback envia scanners para Tier 1 (cache/estático) e requisições autenticadas para Tier 2 (LLM), respeitando teto de tokens;
* expiração automática (`TTL`) remove isca dinâmica vencida com hash íntegro e preserva isca adulterada;
* cliente de modelo contra HTTP falso devolve placements e payloads HTTP válidos, inclusive com `base_url = 127.0.0.1`, resposta em bloco de código e JSON inválido (falha fechada);
* geração de token é única, sem prefixo comum, e `secret_hmac` não permite recuperar o segredo.

##### 18.2 Adversariais

* fuga de raiz ou escape de `approved_zone` por symlink, junction, UNC, 8.3 e ADS;
* rajada de eventos `recon` respeita `cooldown_seconds` e `max_tokens` da zona sem inundar o diretório;
* corrida TOCTOU: arquivo criado entre validação e plantio $\rightarrow$ falha segura;
* plantio idempotente: rodar duas vezes não duplica nem sobrescreve;
* crash no meio do plantio não deixa arquivo sem inventário;
* remoção recusa arquivo com hash alterado sem `--force`;
* token apagado por fora gera `missing` + alarme, não silêncio;
* SACL removida por fora gera `blind`;
* política de auditoria desligada gera `blind`;
* agente morto gera `blind` após 3 heartbeats;
* log truncado gera lacuna detectada;
* *Denial of Wallet*: enxurrada de requisições HTTP em `/t/<id>` é absorvida pela Camada 1 (filtro/cache) sem estourar o orçamento da LLM;
* *prompt injection* no digest ou no corpo/header de um `POST` malicioso no callback não produz caminho proibido aprovado nem altera a serialização HTTP.

##### 18.3 Integração e E2E

* Windows, admin: plantio real, SACL aplicada, leitura por processo controlado, 4663 lido, alarme gravado, selftest verde duas vezes seguidas;
* fluxo adaptativo completo: falhas de acesso agregadas (`recon`) $\rightarrow$ plantio automático em `approved_zone` $\rightarrow$ leitura da nova isca $\rightarrow$ hit no callback com resposta stateful da LLM registrada em `callback_sessions`;
* ciclo de boot com tarefa agendada: agente volta sozinho e heartbeat retoma;
* coletor central com TLS e pin: enrolamento, ingestão e rejeição de certificado errado;
* callback: hit Tier 1 e Tier 2 gravam alarme sem vazar segredos internos;
* webhook: entrega assinada, retry e falha sem perder alarme local;
* backup/restore do banco e `verify` pós-restore.

##### 18.4 Teste de descoberta

Script que joga o papel de atacante: varre o repositório procurando padrão comum, nomes suspeitos, domínio do coletor e strings de token; mede quantas iscas encontra. Meta: nenhum marcador literal compartilhado sobrevive a uma varredura simples; achado isolado não revela as demais.

##### 18.5 Contrato de modelo local

Servidor HTTP falso no CI para os formatos de planejamento e simulação HTTP; teste opt-in contra Ollama (`127.0.0.1:11434/v1`, ex: `Qwen 3.5 9B`) validando que a mesma configuração troca hospedado por local. O runtime do modelo não é empacotado.

##### 18.6 CI

`windows-latest` para parsers e validador; `ubuntu-latest` para núcleo portável; testes que exigem admin ficam em suíte marcada, executada em runner dedicado ou manualmente com script reproduzível.

---

#### 19. Critérios de aceitação

1. `doctor` e `selftest` verdes em host limpo, Windows, com elevação.
2. Uma leitura real de isca gera alarme com usuário, processo, PID, caminho e hora em menos de 10 s ($p_{95}$, loopback).
3. Host com agente parado, auditoria desligada, SACL removida ou log truncado aparece como `blind` em até 2 minutos.
4. Plantio (estático ou reativo) recusa 100% dos casos de fuga de raiz, fuga de `approved_zone`, arquivo existente e caminho fora da cobertura do índice.
5. Nenhum valor de segredo real, conteúdo de arquivo ou trecho de código sai do host em direção ao coletor ou ao modelo.
6. Nenhum alarme forjado ou replay é aceito pelo coletor.
7. Um hit de callback gera alarme com IP, User-Agent e horário; rajadas de scanners são absorvidas pela Camada 1 (cache/estático) e sessões autenticadas mantêm coerência de estado na Camada 2 (LLM) sem estourar o orçamento de tokens.
8. Remoção apaga só arquivo íntegro do inventário e reporta o que ficou para trás; iscas dinâmicas expiram automaticamente após o TTL.
9. Teste de descoberta não encontra padrão compartilhado entre iscas.
10. Consola não aceita bind externo sem TLS e autenticação, nem `POST` sem CSRF.

---

#### 20. Riscos e decisões abertas

| Risco | Impacto | Mitigação |
| :--- | :--- | :--- |
| GPO sobrescreve auditoria local | cegueira silenciosa | drift + 4719 + `doctor` |
| Agente manual morre no boot | janela cega | tarefa agendada + heartbeat + `blind` |
| Backup/VSS não gera 4663 | ponto cego | documentado; complementar com callback |
| Atacante acha o padrão e limpa tudo | perda de cobertura | anti-descoberta + cooldown + delete como alarme |
| Ruído de AV/indexador | fadiga de alarme | denylist com severidade baixa |
| Modelo hospedado recebe dado sensível | vazamento | digest redigido + opção offline |
| Vazamento do SQLite | iscas inúteis | ACL, DPAPI, sem cópia em repo |
| Push protection em isca commitada | incidente falso | `decoy` só em formatos seguros e aprovação manual |
| Log Security rotaciona | perda de evento | bookmark + detecção de lacuna |
| Falso positivo de preview de link | ruído em callback | rótulo por User-Agent (Tier 1), triagem |
| Denial of Wallet (DoW) no callback | estouro de custo LLM | filtro determinístico Tier 1 + cache + teto horário de tokens |
| Detecção por latência da LLM no callback | adversário abandona sessão | modelos rápidos (Flash/Nano/SLM) + cache de respostas |
| Poluição de disco por plantio reativo | acúmulo de iscas dinâmicas | `approved_zones` com cota máxima, cooldown e expiração (`TTL`) |

Decisões ainda em aberto, a fechar antes de implementar:
1. Control plane local na mesma máquina ou coletor central desde o início? (o payload e o schema já suportam os dois)
2. Iscas `decoy` commitadas entram no escopo inicial ou só `local` e `runtime_copy`?
3. Existe GPO de domínio que possa sobrescrever auditoria? Isso define se o monitor de drift é requisito duro.
4. Tarefa agendada no boot é aceitável como modo padrão enquanto o serviço Windows não existe?
5. Qual janela de retenção de alarmes e sessões de callback a organização exige (90 dias é o padrão proposto)?
6. Quais diretórios-sandbox serão habilitados como `approved_zones` na implantação inicial e qual o teto horário de tokens LLM (`token_budget_hourly`) por sistema?
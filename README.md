# MelliWIRE

> **Decepção ativa e adaptativa para detecção precoce de intrusão em repositórios e hosts — com auditoria nativa do sistema operacional, iscas dinâmicas governadas e resposta em tempo real.**

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![Windows](https://img.shields.io/badge/Windows-SACL%20%2B%20Event%20ID%204663-0078D6)
![Linux](https://img.shields.io/badge/Linux-auditd%20%2F%20inotify-FCC624)
![Status](https://img.shields.io/badge/Hack%20Brasil-Demo%20Pronta-brightgreen)

> 🎥 **Vídeo de Demonstração:** https://www.youtube.com/watch?v=Tnx3mC0tMWI

---

## Sumário

1. [O Problema e a Solução](#o-problema-e-a-solução)
2. [Como Funciona (Arquitetura)](#como-funciona-arquitetura)
3. [Principais Diferenciais Técnicos](#principais-diferenciais-técnicos)
4. [Pré-requisitos](#pré-requisitos)
5. [Instalação Rápida](#instalação-rápida)
6. [Guia Prático: Como Testar em 3 Níveis](#guia-prático-como-testar-em-3-níveis)
   - [Nível 1 — Diagnóstico e Auto-teste Nativo (`doctor` e `selftest`)](#nível-1--diagnóstico-e-auto-teste-nativo-doctor-e-selftest)
   - [Nível 2 — Execução Completa (Console Web + Control Plane + Agente)](#nível-2--execução-completa-console-web--control-plane--agente)
   - [Nível 3 — Teste ao Vivo de Isca Dinâmica + SACL Automática + Alarme 4663](#nível-3--teste-ao-vivo-de-isca-dinâmica--sacl-automática--alarme-4663)
7. [Executando a Suíte de Testes (`pytest`)](#executando-a-suíte-de-testes-pytest)
8. [Estrutura do Repositório](#estrutura-do-repositório)
9. [Segurança por Design](#segurança-por-design)
10. [Equipe — Hack Brasil](#equipe--hack-brasil)

---

## O Problema e a Solução

Quando um invasor ou malware obtém acesso a uma estação de trabalho ou servidor de desenvolvimento, os primeiros passos quase sempre envolvem **reconhecimento local** (busca por `.env`, chaves, credenciais e arquivos de configuração) seguido de **movimentação lateral**. Ferramentas tradicionais baseadas apenas em assinaturas geram alto volume de falsos positivos ou detectam o incidente tarde demais.

O **MelliWIRE** inverte a assimetria com uma abordagem de **decepção defensiva ativa**:

1. **Mapeia** a estrutura de diretórios/repositórios locais sem expor segredos reais.
2. **Planta *honeytokens* realistas** (arquivos-isca) em locais estratégicos — sem jamais rastreá-los no Git ou sobrescrever arquivos legítimos.
3. **Monitora acessos no nível do sistema operacional** usando **SACL nativa + Event ID `4663`** no Windows (ou `auditd` / `inotify` no Linux), capturando leitura, modificação ou remoção com usuário, processo e PID.
4. **Expande dinamicamente sob ataque**: ao detectar rajadas de reconhecimento (`recon_burst`) ou toque em uma isca, o motor adaptativo planta novas iscas dentro de **zonas pré-aprovadas (`approved_zones`)** e o agente aplica auditoria automaticamente no próximo *heartbeat*.
5. **Engaja e registra callbacks**: se o atacante tentar usar uma URL/credencial da isca, o `CallbackServer` responde de forma contextual e consolida toda a linha do tempo na **Console Web**.

---

## Como Funciona (Arquitetura)

```text
+-----------------------------------------------------------------------------+
|                        CONTROL PLANE (server.py :8787)                      |
|                                                                             |
|  +------------------+   +--------------------+   +-----------------------+  |
|  |   Console Web    |   |     Collector      |   |    CallbackServer     |  |
|  |  (api.py + UI)   |<->| (HMAC + Dedupe +   |<->|  (Engajamento HTTP /  |  |
|  +------------------+   |  Heartbeat Sync)   |   |   LLM contextual)     |  |
|           ^             +---------+----------+   +-----------------------+  |
|           |                       |                                         |
|           v                       v                                         |
|  +-------------------------------------------+   +-----------------------+  |
|  |        SQLite (WAL Mode — db.py)          |<->|    AdaptiveEngine     |  |
|  | hosts | tokens | approved_zones | alarms  |   | (adaptive.py +        |  |
|  +-------------------------------------------+   |  planner/planter)     |  |
|                                                  +-----------------------+  |
+---------------------------------------+-------------------------------------+
                                        |
                    HMAC-SHA256 + Nonce | /v1/heartbeat (sync inventário)
                    /v1/ingest/file     | /v1/ingest/recon
                                        v
+-----------------------------------------------------------------------------+
|                       HOST AGENT (agent/host_agent.py)                      |
|                                                                             |
|  * Aplica SACL (0x10003) automaticamente em iscas estáticas e dinâmicas     |
|  * Coleta Event ID 4663 / falhas de acesso (Windows) ou auditd/inotify      |
|  * Agrega rajadas de reconhecimento (ReconAggregator)                       |
|  * Mantém manifesto local (manifest.json) e credenciais HMAC isoladas       |
+-----------------------------------------------------------------------------+
```

### Ciclo das Iscas Dinâmicas (Ponta a Ponta)

1. **Governança (`approved_zones`):** o operador define zonas autorizadas com `path_prefix` (sandbox), `max_tokens` (teto simultâneo), `ttl_seconds` (expiração automática), `cooldown_seconds` e orçamento horário.
2. **Gatilho (`collector.py`):** um evento de reconhecimento (`recon_burst`) ou toque em arquivo aciona o `AdaptiveEngine` em background (worker isolado com SQLite WAL).
3. **Planejamento e Plantio Atômico (`planner.py` + `planter.py`):** o validador bloqueia *path traversal*, *symlinks* fora da raiz e arquivos versionados no Git; a isca é criada atomicamente (`O_CREAT | O_EXCL`, permissão `0o600`) com expiração agendada.
4. **Sincronização Zero-Touch (`collector.py` <-> `host_agent.py`):** no próximo `/v1/heartbeat`, o agente recebe o inventário atualizado, detecta os novos tokens e aplica a SACL nativa do Windows automaticamente.
5. **Expiração e Integridade (`verify()`):** vencido o TTL, iscas íntegras são removidas automaticamente do disco e marcadas como `expired`; alterações inesperadas são sinalizadas como `tampered`.

---

## Principais Diferenciais Técnicos

* **Auditoria nativa do SO (sem polling frágil):** no Windows, usa SACL (`0x10003`) via Win32 API e leitura real do Event Log de Segurança (`Event ID 4663`).
* **Comunicação autenticada ponta a ponta:** todas as requisições agente -> coletor usam assinatura **HMAC-SHA256**, validação de janela temporal e proteção contra *replay* (`NonceCache`).
* **Iscas indistinguíveis:** IDs aleatórios de 128 bits em Crockford Base32 sem prefixos óbvios, e persistência apenas do `secret_hmac` (o segredo puro nunca fica gravado no banco).
* **Autoproteção operacional:** *rate limit* por zona (`cooldown_seconds`), limite rígido de arquivos (`max_tokens`), limpeza automática por TTL e verificação de integridade SHA-256.
* **Diagnóstico integrado (`doctor` e `selftest`):** permite comprovar em um único comando que o ambiente está auditando eventos reais do sistema operacional.

---

## Pré-requisitos

* **Python 3.12+** (com `pip` e `pytest` instalados).
* **Sistema Operacional:**
  * **Windows 10/11 ou Windows Server (Recomendado para a demo):** abrir o terminal (**PowerShell** ou **Git Bash**) **como Administrador** (necessário para `SeSecurityPrivilege`, manipulação de SACL e leitura do Security Event Log).
  * **Linux:** suporte via `auditd` (`auditctl`) com fallback para `inotify`.

### Habilitando a Auditoria de Sistema de Arquivos no Windows (1 vez)

Em um terminal aberto **como Administrador**, execute:

```powershell
auditpol /set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:enable /failure:enable
```

> Este comando ativa o registro do **Event ID 4663** (acesso a objetos de sistema de arquivos) apenas para arquivos que possuam uma SACL aplicada pelo MelliWIRE — sem gerar ruído no restante do sistema.

---

## Instalação Rápida

Clone o repositório e instale o projeto em modo editável:

```bash
git clone https://github.com/DeusData/melliwire.git
cd melliwire
pip install -e .
```

*(Opcional, para executar a suíte de testes automatizados)*:

```bash
pip install pytest
```

---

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
auditpol /set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:enable /failure:enable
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
python -c "from melliwire.collector import Collector; c = Collector(db_path=r'..\demo_state\demo_melliwire.db'); print(c.create_enroll_code(host_id='HOST-FINTECH-01'))"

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

---

## Guia Prático: Como Testar em 3 Níveis

Escolha o nível desejado abaixo — recomendamos começar pelo **Nível 1** (leva menos de 10 segundos).

---

### Nível 1 — Diagnóstico e Auto-teste Nativo (`doctor` e `selftest`)

Em um terminal aberto **como Administrador**:

#### 1. Verificar a saúde do ambiente (`doctor`)

```bash
python -m melliwire.cli doctor
```

O `doctor` valida privilégios administrativos, política de auditoria do SO, integridade do banco e hashes das iscas cadastradas.

#### 2. Executar o auto-teste real ponta a ponta (`selftest`)

```bash
python -m melliwire.cli selftest
```

**O que acontece nos bastidores durante o `selftest`:**
1. Cria um arquivo-isca temporário isolado.
2. Aplica uma **SACL real (`0x10003`)** no arquivo.
3. Executa uma leitura real do arquivo.
4. Captura o **Event ID 4663** diretamente do Windows Security Event Log.
5. Envia o evento assinado com **HMAC-SHA256** ao coletor, persiste no SQLite (WAL) e gera o alarme.
6. Remove o arquivo temporário e limpa o ambiente automaticamente.

Resultado esperado: saída com status **`PASS`** e código de retorno `0`.

---

### Nível 2 — Execução Completa (Console Web + Control Plane + Agente)

Para explorar a **Console Web** e o fluxo completo em execução contínua, utilize **dois terminais**:

#### Terminal 1 — Subir o Control Plane e a Console Web

```bash
python -m melliwire.cli serve --host 127.0.0.1 --port 8787
```

Acesse no navegador:

```text
http://127.0.0.1:8787
```

> Na Console Web, gere um **código de enroll** para registrar o agente do host (ou consulte a seção de Hosts).

#### Terminal 2 (como Administrador) — Enrolar e iniciar o `HostAgent`

Substitua `<CODIGO_DE_ENROLL>` pelo código gerado na Console:

```bash
python -m melliwire.cli agent enroll --collector http://127.0.0.1:8787 --code <CODIGO_DE_ENROLL>
python -m melliwire.cli agent run --interval 2
```

#### Testando na prática pela Console

1. **Mapeie um repositório/pasta de teste** pela interface da Console.
2. **Aprove o plantio de uma isca** (ou crie uma **Zona Pré-Aprovada** para expansão adaptativa).
3. Aguarde o próximo *heartbeat* do Terminal 2 — o agente sincroniza o inventário e aplica a SACL automaticamente.
4. **Simule um atacante lendo a isca** (por exemplo, abra o arquivo no Bloco de Notas ou execute `cat <caminho_da_isca>`).
5. Em até 2 segundos, o **alarme aparece em tempo real na Console Web** com usuário, processo, PID e linha do tempo do incidente.

---

### Nível 3 — Teste ao Vivo de Isca Dinâmica + SACL Automática + Alarme 4663

Se quiser validar em **um único comando** (sem configuração manual) o ciclo completo de **enroll -> heartbeat -> surgimento de isca dinâmica -> aplicação automática de SACL -> leitura real -> captura do Event ID 4663 -> geração de alarme**, execute o script abaixo no **Git Bash como Administrador**:

```bash
python - <<'EOF'
import tempfile, threading, time
from pathlib import Path
from melliwire.server import create_server
from melliwire.agent.host_agent import HostAgent

with tempfile.TemporaryDirectory() as td:
    tmp = Path(td)
    bait = tmp / "dynamic_decoy.env"
    bait.write_text("APP_ID=MELLIWIRE_DEMO_SYNC\n", encoding="utf-8")

    srv = create_server(
        host="127.0.0.1",
        port=0,
        db_path=tmp / "melli.db",
        enable_blind_monitor=False,
        enable_console=False,
    )
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    code = srv.collector.create_enroll_code()

    agent = None
    try:
        agent = HostAgent(state_dir=tmp / "agent_state")
        agent.enroll(collector_url=url, code=code, host_id="win-live-demo")

        # 1. Primeiro heartbeat: inventário inicialmente vazio
        r1 = agent.run_once(send_heartbeat=True)
        print("HB1:", r1["manifest_sync"])

        # 2. Simula uma isca dinâmica gravada no banco após o agente já estar ativo
        srv.conn.execute(
            """INSERT INTO tokens (
                id, system_id, host_id, origin, kind, path, sha256, style,
                secret_hmac, state, planted_at
            ) VALUES (
                'TOK_DYN_01', 'sys1', 'win-live-demo', 'recon_triggered', 'local',
                ?, 'abc', 'env', 'hmac', 'planted', '2026-11-27T00:00:00Z'
            )""",
            (str(bait),),
        )
        srv.conn.commit()

        # 3. Segundo heartbeat: descobre TOK_DYN_01 e aplica SACL automaticamente
        r2 = agent.run_once(send_heartbeat=True)
        print("HB2:", r2["manifest_sync"])

        # 4. Leitura real da isca: dispara Event ID 4663 -> coleta -> alarme no Collector
        _ = bait.read_text(encoding="utf-8")
        time.sleep(0.8)
        r3 = agent.run_once(send_heartbeat=False)
        print("READ_EVENT:", r3["file_events_collected"], r3["file_response"])
    finally:
        if agent is not None:
            agent.close()
        srv.adaptive_engine.shutdown()
        srv.shutdown()
        srv.server_close()
        try:
            srv.db.close()
        except Exception:
            pass
        try:
            srv.conn.close()
        except Exception:
            pass
EOF
```

#### Saída Esperada

```text
HB1: {'added_tokens': [], 'added_roots': [], 'audit': None}
HB2: {'added_tokens': ['TOK_DYN_01'], 'added_roots': [], 'audit': {'mode': 'windows_sacl', 'applied': ['TOK_DYN_01'], 'errors': {}}}
READ_EVENT: 3 {'status': 200, 'body': {'status': 'ok', 'processed': 2, 'deduplicated': 1, 'alarm_ids': ['ALM-...']}}
```

---

## Executando a Suíte de Testes (`pytest`)

Para rodar toda a suíte (em terminal **como Administrador** no Windows):

```bash
python -m pytest -q
```

Para executar o **escopo completo de Windows** (desselecionando os testes unitários específicos de kernel Linux como `inotify`/`auditd` e caminhos POSIX):

```bash
python -m pytest -q -k "not (linux_inotify_fallback or test_selftest_linux_standalone_live_e2e or test_selftest_linux_subprocess_reader_and_persisted_sqlite_wal or test_selftest_runner_returns_dataclass_and_formats_report or test_selftest_verify_alarm_native_selftest_origin_and_payload_validation or test_selftest_linux_auditd_simulated_e2e_and_cleanup or test_check_audit_policy_linux_auditd_lost_inotify_warn_and_fail or test_normalize_posix_symlinks_and_deleted_target or test_recon_aggregator_4625_linux_eacces_and_enrolled_roots)"
```

> **Nota sobre testes multiplataforma:** a suíte contém testes direcionados tanto a Windows quanto a Linux (`auditd`, `inotify`, symlinks POSIX e quebras de linha `\n`). No Windows como Administrador, todos os testes funcionais, adaptativos, de rede, banco WAL, plantio seguro, API e integração E2E nativa passam.

---

## Estrutura do Repositório

```text
melliwire/
├── src/melliwire/                 # Control Plane, Motor Adaptativo, Agente e Console
│   ├── cli.py                     # Interface CLI (serve, agent, doctor, selftest)
│   ├── server.py                  # Servidor HTTP unificado (ReusableThreadingServer)
│   ├── collector.py               # Ingestão HMAC, deduplicação, heartbeat sync e webhooks
│   ├── adaptive.py                # AdaptiveEngine (zonas aprovadas, cota, cooldown, TTL)
│   ├── callback.py                # CallbackServer (engajamento de credenciais/URLs isca)
│   ├── db.py                      # Schema SQLite e acesso concorrente em modo WAL
│   ├── api.py                     # API REST da Console Web
│   ├── doctor.py                  # Diagnóstico de ambiente e integridade de hashes
│   ├── selftest.py                # Auto-teste ponta a ponta real no SO
│   ├── engine/                    # Motor de mapeamento, planejamento e plantio seguro
│   │   ├── planner.py             # Propostas de iscas (estáticas e adaptativas)
│   │   ├── planter.py             # Criação atômica (O_CREAT|O_EXCL), validação e TTL/verify
│   │   ├── validator.py           # Bloqueio de path traversal, symlinks e arquivos no Git
│   │   └── store.py               # Persistência auxiliar de tokens e propostas
│   ├── agent/
│   │   ├── host_agent.py          # Agente de host (enroll, heartbeat, coleta, SACL)
│   │   └── ...                    # Parsers de eventos 4663/auditd, normalização de paths
│   └── web/                       # Frontend estático da Console Panorâmica
│
└── tests/                         # Suíte de testes unitários e de integração E2E
```

---

## Segurança por Design

* **Zero impacto em arquivos versionados:** `validator.py` e `planter.py` impedem o plantio sobre arquivos rastreados no Git, *symlinks* ou caminhos fora da raiz/zona aprovada.
* **Sem segredos em claro no banco:** apenas o `secret_hmac` é armazenado na tabela `tokens`.
* **Proteção contra replay e spoofing:** requisições assinadas com `HMAC-SHA256(method, path, timestamp, nonce, body_sha256)` validadas por `NonceCache`.
* **Contenção do motor adaptativo:** o `AdaptiveEngine` nunca planta fora de uma `approved_zone` ativa, respeitando sempre `max_tokens`, `cooldown_seconds`, `token_budget_hourly` e `ttl_seconds`.
* **Trilha de auditoria imutável:** ações críticas de plantio e expiração são registradas em `audit_log`.

---

## Equipe — Hack Brasil

* **Projeto:** MelliWIRE
* **Evento:** Hack Brasil
* **Integrantes:** Vitor Hohmann, Miguel Vasconcelos, Heitor Enrico, João Pedro Dias
* **Licença:** Apache 2.0 (Open Core)

## Licença

Este repositório segue o modelo **Open Core**: o núcleo do MelliWIRE (CLI, agente de host, coletor, callback e console local) é distribuído sob a licença **Apache 2.0** (veja [LICENSE](LICENSE)). Recursos de gestão centralizada de frota, servidores gerenciados e conectores SIEM compõem a **Plataforma Enterprise** fechada.
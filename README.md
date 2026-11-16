# Ferramenta de honeytokens

O código cobre mapa, sugestão, validação e plantio. Agente, alarme e servidor de callback ainda não estão aqui.

Produto novo, ao lado do [codebase-memory-mcp](https://github.com/DeusData/codebase-memory-mcp). Esse projeto não é alterado: ele só é chamado pela CLI (`index_repository`, `get_architecture`, `search_graph`, `search_code`, `trace_path`). Só entra sistema que o operador administra. O agente observa apenas os caminhos plantados, nunca o disco inteiro e nunca o conteúdo dos arquivos.

## O que a primeira entrega faz

- Enrola um repositório e os hosts onde esse código roda.
- Monta um mapa estrutural e pede a um modelo, via API OpenAI-compatível, uma lista de arquivos isca.
- O operador aprova. A ferramenta grava só arquivos novos, com segredo gerado na máquina local.
- Um agente no host, elevado, emite alarme quando esse arquivo é aberto ou lido, com usuário e processo.
- O mesmo alarme também dispara se a URL embutida no isca for chamada fora da máquina.

Fica para depois, de propósito: editar arquivo que já existe, gatilho de banco, rota HTTP isca, agente Linux, serviço Windows instalado, e-mail, driver de kernel, canário de nuvem (chave IAM). A troca para modelo local não espera essas fases: é o mesmo cliente HTTP, com outra URL.

## Fluxo

```mermaid
flowchart LR
  enroll[Enroll] --> cbm[CodebaseMemory]
  cbm --> digest[MapDigest]
  digest --> model[PlacementModel]
  model --> review[Approval]
  review --> plant[Planter]
  plant --> inventory[Inventory]
  inventory --> agent[HostAgent]
  agent --> bus[AlarmBus]
  callback[TokenUrlHit] --> bus
```

## Mapa

Na pasta do Honeywire, `$env:PYTHONPATH = "src"; python -m honeywire CAMINHO` lê a pasta, indexa se precisar e imprime o mapa.

Sem argumento, `python -m honeywire` abre a janela para escolher a pasta. Com uma pasta, o comando ainda imprime o mapa.

O adaptador roda `codebase-memory-mcp cli` com o daemon já iniciado e grava um digest, não o código.

O digest leva: árvore de pastas ignorando `.git`, `node_modules`, `vendored` e lockfiles; linguagens e hotspots de `get_architecture`; arquivos de config, env, CI, Docker, Kubernetes e docs achados por `search_code`; rotas e serviços de `trace_path` nos modos `topology` e `run`.

Não entra no prompt valor de segredo, `.env` real, nem trecho de código. Se o índice não cobrir um caminho, `check_index_coverage` marca o buraco e o plantio não inventa lugar ali.

## Modelo

Um único cliente: `POST {base}/chat/completions`. O endereço padrão é o modelo local em `http://127.0.0.1:11434/v1`. `MODEL_NAME` é o nome desse modelo. `MODEL_BASE_URL` só muda o endereço se ele estiver em outra porta.

O modelo devolve JSON: caminho relativo novo, tipo (`env`, `config`, `doc`, `ci`, `k8s`, `home`), nome camuflado no estilo do repositório, e uma frase de porquê. O valor do token não vem do modelo. Sem o modelo, um gerador por regra ainda propõe nomes genéricos (`.env.backup`, `config/payments.local.json`) para o mapa não ficar parado.

Teto padrão: 15 iscas por repositório, no máximo 2 por diretório. Tudo é proposta até o operador aprovar no CLI ou na página local.

## Plantio

Cada token é `hw_<id>_<random>` mais uma URL `http://<coletor>/t/<id>`. O `id` é o que o alarme reconhece. O inventário (caminho, host, hash, status) fica no SQLite do control plane, fora do repositório. Se esse banco vazar, as iscas deixam de servir.

O plantador recusa caminho fora da raiz enrolada, arquivo que já existe, e qualquer coisa na lista de exclusão. Primeira versão só cria arquivo. Remover apaga os arquivos listados no inventário e tira a auditoria do host. Commit no git é decisão do operador; apagar o arquivo não apaga clone nem histórico.

No runtime, a mesma isca pode ser copiada para um diretório de app no host enrolado (por exemplo a pasta de config do serviço). Continua sendo arquivo novo, vigiado pelo mesmo agente.

## Agente e alarme

Ler arquivo não aparece em watcher comum de diretório. No Windows, a primeira versão usa auditoria de objeto, porque o operador está no Windows:

- O agente roda elevado.
- Liga a subcategoria de auditoria de sistema de arquivos só se ainda estiver desligada, e avisa que isso é mudança da máquina.
- Põe SACL de sucesso só no arquivo isca (leitura, escrita, exclusão). Evento 4663 só nasce onde existe SACL.
- Lê o log Security, filtra 4663 cujo `ObjectName` está no inventário, e manda ao coletor: id do token, usuário, processo, máscara de acesso, hora. Sem conteúdo de arquivo.

Backup e indexador (Defender, Windows Search) entram numa denylist configurável e gravam alarme em severidade baixa, para não esconder um acesso real.

Linux, fase seguinte: regra `auditd` só naqueles caminhos (`-p r`), com o mesmo payload. `inotify` fica como reserva e não traz processo.

O coletor deduplica o mesmo token + processo + host numa janela de 60 segundos. A página local lista os alarmes. Um webhook opcional recebe o mesmo JSON. Não há fila humana para o alarme nascer.

A URL dentro do arquivo cobre o caso em que a isca sai da máquina: o agente local não vê essa leitura. O hit cai na mesma tabela, com origem `callback`.

## Dados

SQLite, um arquivo no control plane:

- `systems`: raiz do repo, hosts, status
- `proposals`: JSON do modelo, `draft` ou `approved` ou `rejected`
- `tokens`: id, caminho, host, hash, `planted` ou `removed`
- `alarms`: token, host, usuário, processo, origem (`file` ou `callback`), severidade, hora

Código em Python 3.12, biblioteca padrão (`sqlite3`, `http.server`, `urllib.request`). CLI `honeywire`. A página de aprovação e a lista de alarmes são HTML servido por esse processo. O agente da primeira versão é o mesmo programa em `honeywire agent`, elevado, não um serviço instalado. Serviço Windows entra quando o evento 4663 estiver estável.

## Fases

1. Control plane, inventário e enrolamento de uma raiz local.
2. Adaptador do codebase-memory-mcp e digest.
3. Planejador com o cliente de API e o gerador por regra.
4. Aprovação e plantio de arquivos novos, com remoção.
5. Agente Windows no 4663 e a página de alarmes, mais o webhook.
6. URL de callback no mesmo barramento.
7. Apontar `MODEL_BASE_URL` para um modelo local e registrar isso num teste de contrato. Não empacotar o runtime do modelo.
8. Agente Linux, cópia de isca para diretório de runtime, depois linha de banco e rota HTTP isca no mesmo esquema de alarme.

## Testes da primeira entrega

- Digest de uma árvore fixture não inclui valor de `.env`.
- Plantador recusa caminho fora da raiz e arquivo existente.
- Parser de um XML 4663 de fixture extrai processo e caminho.
- Dois eventos iguais na janela viram um alarme.
- Cliente de modelo contra um HTTP falso, inclusive uma URL `127.0.0.1`, devolve a lista de placements.

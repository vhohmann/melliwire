import argparse
import csv
import io
import json
import os
from pathlib import Path
import sys

from melliwire.agent.host_agent import HostAgent
from melliwire.db import Database, init_storage, parse_ttl_seconds
from melliwire.doctor import format_doctor_report, run_doctor
from melliwire.reports.html_export import generate_html_report
from melliwire.secrets_store import default_config_path, default_db_path
from melliwire.selftest import format_selftest_report, run_selftest
from melliwire.server import run_server
from melliwire.web.mock_server import ConsoleDataProvider

# Exit codes padronizados (§15 do .md)
EXIT_OK = 0
EXIT_USAGE_ERROR = 1
EXIT_CHECK_FAILED = 2
EXIT_POLICY_REFUSED = 3


def _default_config_path() -> Path:
    return default_config_path()


def _emit(payload: dict, human_text: str, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(human_text)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="melliwire",
        description="Melliwire — Decepção Adaptativa, Coletor e Consola Visual Local",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. init
    p_init = subparsers.add_parser("init", help="Cria banco, config e diretórios fora do repositório")
    p_init.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_init.add_argument("--config", help="Caminho opcional do config.toml")
    p_init.add_argument("--dry-run", action="store_true", help="Simula sem gravar no disco")
    p_init.add_argument("--json", action="store_true", help="Saída estruturada em JSON")

    # 2. enroll
    p_enroll = subparsers.add_parser("enroll", help="Enrola raiz de repositório e host")
    p_enroll.add_argument("--root", required=True, help="Caminho da raiz do repositório")
    p_enroll.add_argument("--host", required=True, help="Identificador do host")
    p_enroll.add_argument("--name", help="Nome amigável opcional do sistema")
    p_enroll.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_enroll.add_argument("--dry-run", action="store_true")
    p_enroll.add_argument("--json", action="store_true")

    # 3. zone (add / list)
    p_zone = subparsers.add_parser("zone", help="Gerencia zonas sandbox pré-aprovadas")
    zone_subs = p_zone.add_subparsers(dest="zone_command", required=True)

    p_zone_add = zone_subs.add_parser("add", help="Pré-autoriza diretório sandbox para plantio reativo")
    p_zone_add.add_argument("--system", required=True)
    p_zone_add.add_argument("--host", help="Host associado (opcional se já vinculado ao sistema)")
    p_zone_add.add_argument("--path", required=True)
    p_zone_add.add_argument("--max-tokens", type=int, default=5)
    p_zone_add.add_argument("--ttl", default="24h")
    p_zone_add.add_argument("--cooldown", type=int, default=60)
    p_zone_add.add_argument("--budget", type=int, default=5000)
    p_zone_add.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_zone_add.add_argument("--dry-run", action="store_true")
    p_zone_add.add_argument("--json", action="store_true")

    p_zone_list = zone_subs.add_parser("list", help="Lista zonas aprovadas")
    p_zone_list.add_argument("--system")
    p_zone_list.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_zone_list.add_argument("--json", action="store_true")

    # 4. map
    p_map = subparsers.add_parser("map", help="Gera MapDigest redigido e verifica cobertura")
    p_map.add_argument("--system", required=True)
    p_map.add_argument("--json", action="store_true")

    # 5. propose
    p_propose = subparsers.add_parser("propose", help="Gera propostas de iscas (LLM ou regras)")
    p_propose.add_argument("--system", required=True)
    mode_group = p_propose.add_mutually_exclusive_group()
    mode_group.add_argument("--model", action="store_true")
    mode_group.add_argument("--rules", action="store_true")
    p_propose.add_argument("--limit", type=int, default=5)
    p_propose.add_argument("--dry-run", action="store_true")
    p_propose.add_argument("--json", action="store_true")

    # 6. review
    p_review = subparsers.add_parser("review", help="Revisa e aprova propostas estáticas")
    p_review.add_argument("--system")
    p_review.add_argument("--yes", action="store_true")
    p_review.add_argument("--dry-run", action="store_true")
    p_review.add_argument("--json", action="store_true")

    # 7. plant
    p_plant = subparsers.add_parser("plant", help="Planta iscas aprovadas no disco")
    p_plant.add_argument("--proposal")
    p_plant.add_argument("--dry-run", action="store_true")
    p_plant.add_argument("--json", action="store_true")

    # 8. verify
    p_verify = subparsers.add_parser("verify", help="Verifica hashes, SACLs e expira iscas com TTL vencido")
    p_verify.add_argument("--system")
    p_verify.add_argument("--fix-sacl", action="store_true")
    p_verify.add_argument("--dry-run", action="store_true")
    p_verify.add_argument("--json", action="store_true")

    # 9. remove
    p_remove = subparsers.add_parser("remove", help="Remove isca íntegra do disco e do inventário")
    p_remove.add_argument("--token", required=True)
    p_remove.add_argument("--force", action="store_true", help="Força remoção mesmo com hash divergente")
    p_remove.add_argument("--dry-run", action="store_true")
    p_remove.add_argument("--json", action="store_true")

    # 10. sessions (Integrado com ConsoleDataProvider)
    p_sessions = subparsers.add_parser("sessions", help="Lista sessões de engajamento Tier 1 / Tier 2")
    p_sessions.add_argument("--token")
    p_sessions.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_sessions.add_argument("--mock", action="store_true", help="Usa dados simulados")
    p_sessions.add_argument("--json", action="store_true")

    # 11. serve (Integrado com melliwire/web/app.py)
    p_serve = subparsers.add_parser("serve", help="Inicia consola visual local, coletor e callback")
    p_serve.add_argument("--host", default="127.0.0.1", help="Endereço de bind (padrão: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8787, help="Porta HTTP local (padrão: 8787)")
    p_serve.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_serve.add_argument("--mock", action="store_true", help="Executa com dados simulados")

    # 12. agent (enroll / run)
    p_agent = subparsers.add_parser("agent", help="Controla o agente de telemetria no host")
    agent_subs = p_agent.add_subparsers(dest="agent_command", required=True)

    p_agent_enroll = agent_subs.add_parser("enroll", help="Enrola o host usando código de uso único")
    p_agent_enroll.add_argument("--collector", required=True)
    p_agent_enroll.add_argument("--code", required=True)
    p_agent_enroll.add_argument("--host", help="ID opcional do host")
    p_agent_enroll.add_argument("--state-dir", help="Diretório de estado do agente")
    p_agent_enroll.add_argument("--ca-cert", help="Caminho do certificado CA (TLS)")
    p_agent_enroll.add_argument("--cert-pin", help="Pin SHA-256 do certificado do coletor")
    p_agent_enroll.add_argument("--dry-run", action="store_true")
    p_agent_enroll.add_argument("--json", action="store_true")

    p_agent_run = agent_subs.add_parser("run", help="Inicia loop de coleta de eventos e heartbeats")
    p_agent_run.add_argument("--once", action="store_true")
    p_agent_run.add_argument("--state-dir", help="Diretório de estado do agente")
    p_agent_run.add_argument("--interval", type=float, default=2.0)
    p_agent_run.add_argument("--heartbeat-interval", type=float, default=30.0)
    p_agent_run.add_argument("--json", action="store_true")

    # 13. doctor
    p_doctor = subparsers.add_parser("doctor", help="Audita privilégios, SACL, políticas e coletor")
    p_doctor.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_doctor.add_argument("--collector", help="URL do coletor para validação")
    p_doctor.add_argument("--host", help="ID do host a auditar")
    p_doctor.add_argument("--state-dir", help="Diretório de estado do agente")
    p_doctor.add_argument("--json", action="store_true")

    # 14. selftest
    p_selftest = subparsers.add_parser("selftest", help="Executa teste E2E controlado de leitura e alarme")
    p_selftest.add_argument("--collector", help="URL do coletor (omitido = modo autônomo loopback)")
    p_selftest.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_selftest.add_argument("--state-dir", help="Diretório de estado do agente")
    p_selftest.add_argument("--code", help="Código de enrolamento único opcional")
    p_selftest.add_argument("--dry-run", action="store_true")
    p_selftest.add_argument("--json", action="store_true")

    # 15. status (Integrado com ConsoleDataProvider)
    p_status = subparsers.add_parser("status", help="Exibe panorama operacional consolidado")
    p_status.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_status.add_argument("--mock", action="store_true", help="Usa dados simulados")
    p_status.add_argument("--json", action="store_true")

    # 16. export (Integrado com html_export.py e ConsoleDataProvider)
    p_export = subparsers.add_parser("export", help="Exporta inventário, alarmes e relatório visual SVG")
    p_export.add_argument("--format", choices=["json", "csv", "html"], required=True)
    p_export.add_argument("--output", help="Arquivo de destino (padrão: melliwire_dossie.<ext>)")
    p_export.add_argument("--db", help="Caminho opcional do banco SQLite")
    p_export.add_argument("--mock", action="store_true", help="Usa dados simulados")
    p_export.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)

    try:
        if args.command == "serve":
            db_path = Path(args.db) if args.db else None
            run_server(host=args.host, port=args.port, db_path=db_path, mock=args.mock)
            sys.exit(EXIT_OK)

        elif args.command == "export":
            db_path = Path(args.db) if args.db else None
            provider = ConsoleDataProvider(db_path=db_path, mock=args.mock)
            payload = provider.build_report_payload()
            out_file = args.output or f"melliwire_dossie.{args.format}"

            if args.dry_run:
                print(f"[DRY-RUN] Exportação '{args.format}' validada. Destino previsto: {out_file}")
                sys.exit(EXIT_OK)

            if args.format == "html":
                generate_html_report(payload, out_file)
            elif args.format == "json":
                Path(out_file).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            elif args.format == "csv":
                buf = io.StringIO()
                writer = csv.DictWriter(
                    buf,
                    fieldnames=["time", "severity", "type", "user", "process", "ip", "target"],
                )
                writer.writeheader()
                writer.writerows(payload.get("alarms", []))
                Path(out_file).write_text(buf.getvalue(), encoding="utf-8")

            provider.log_audit("local\\cli", "export_report", out_file, f"Formato: {args.format}")
            print(f"[+] Relatório exportado com sucesso: {out_file}")
            sys.exit(EXIT_OK)

        elif args.command == "status":
            db_path = Path(args.db) if args.db else None
            provider = ConsoleDataProvider(db_path=db_path, mock=args.mock)
            pan = provider.get_panorama()
            k = pan["kpis"]
            mode = "mock" if provider.mock else str(provider.db_path)
            summary = (
                f"[Melliwire Status | Fonte: {mode}]\n"
                f"  Iscas ativas: {k['total_iscas']} | Ativadas: {k['iscas_ativadas']} | "
                f"Recon: {k['recon_bloqueados']} | Turnos Tier 2: {k['sessoes_tier2_llm']}"
            )
            _emit({"mode": mode, **pan}, summary, args.json)
            sys.exit(EXIT_OK)

        elif args.command == "sessions":
            db_path = Path(args.db) if args.db else None
            provider = ConsoleDataProvider(db_path=db_path, mock=args.mock)
            data = provider.get_sessions()
            sessions = data["sessions"]
            if args.token:
                sessions = [s for s in sessions if s.get("token_id") == args.token]
            lines = [f"[Sessões de Callback: {len(sessions)}]"]
            for s in sessions:
                lines.append(
                    f"  - {s['id']} | Token: {s['token_id']} | Tier: {s['tier']} | "
                    f"IP: {s['remote_addr']} | Tokens LLM: {s['tokens_used']}"
                )
            _emit({"sessions": sessions}, "\n".join(lines), args.json)
            sys.exit(EXIT_OK)

        elif args.command == "init":
            res = init_storage(
                db_path=Path(args.db) if args.db else None,
                config_path=Path(args.config) if args.config else None,
                dry_run=args.dry_run,
            )
            prefix = "[DRY-RUN] " if args.dry_run else ""
            _emit(
                res,
                f"{prefix}[+] Banco SQLite WAL (v{res['schema_version']}) e configuração prontos:\n"
                f"    DB: {res['db_path']}\n"
                f"    Config: {res['config_path']}",
                args.json,
            )
            sys.exit(EXIT_OK)

        elif args.command == "enroll":
            target_db = Path(args.db) if args.db else default_db_path()
            if args.dry_run:
                payload = {
                    "ok": True,
                    "dry_run": True,
                    "root": str(Path(args.root).expanduser().resolve()),
                    "host_id": args.host,
                    "db_path": str(target_db),
                }
                _emit(payload, f"[DRY-RUN] Enrolamento validado para raiz '{payload['root']}' no host '{args.host}'.", args.json)
                sys.exit(EXIT_OK)
            db = Database(target_db)
            try:
                res = db.enroll_system(args.root, name=args.name, host_id=args.host)
            finally:
                db.close()
            _emit(
                {"ok": True, **res},
                f"[+] Sistema enrolado: {res['system_id']} ({res['root']}) -> host {res['host_id']}",
                args.json,
            )
            sys.exit(EXIT_OK)

        elif args.command == "zone":
            target_db = Path(args.db) if args.db else default_db_path()
            if args.zone_command == "add":
                ttl_sec = parse_ttl_seconds(args.ttl)
                if args.dry_run:
                    payload = {
                        "ok": True,
                        "dry_run": True,
                        "system_id": args.system,
                        "host_id": args.host,
                        "path_prefix": args.path,
                        "max_tokens": args.max_tokens,
                        "ttl_seconds": ttl_sec,
                    }
                    _emit(payload, f"[DRY-RUN] Zona '{args.path}' validada (max={args.max_tokens}, ttl={ttl_sec}s).", args.json)
                    sys.exit(EXIT_OK)
                db = Database(target_db)
                try:
                    host_id = args.host
                    if not host_id:
                        link = db.query_one(
                            "SELECT host_id FROM system_hosts WHERE system_id = ? LIMIT 1",
                            (args.system,),
                        )
                        if not link:
                            raise ValueError("Informe --host ou vincule um host ao sistema via 'melliwire enroll'.")
                        host_id = link["host_id"]
                    zone = db.add_approved_zone(
                        args.system,
                        host_id,
                        args.path,
                        max_tokens=args.max_tokens,
                        ttl_seconds=ttl_sec,
                        cooldown_seconds=args.cooldown,
                        token_budget_hourly=args.budget,
                    )
                finally:
                    db.close()
                _emit(
                    {"ok": True, "zone": zone},
                    f"[+] Zona aprovada: {zone['id']} ({zone['path_prefix']} | max={zone['max_tokens']} | ttl={zone['ttl_seconds']}s)",
                    args.json,
                )
                sys.exit(EXIT_OK)
            elif args.zone_command == "list":
                db = Database(target_db)
                try:
                    zones = db.list_approved_zones(system_id=args.system)
                finally:
                    db.close()
                lines = [f"[Zonas Aprovadas: {len(zones)}]"]
                for z in zones:
                    lines.append(
                        f"  - {z['id']} | system={z['system_id']} | host={z['host_id']} | "
                        f"prefix={z['path_prefix']} | max={z['max_tokens']} | ttl={z['ttl_seconds']}s | state={z['state']}"
                    )
                _emit({"zones": zones}, "\n".join(lines), args.json)
                sys.exit(EXIT_OK)

        elif args.command == "agent":
            state_dir = Path(args.state_dir) if args.state_dir else None
            agent = HostAgent(state_dir=state_dir)
            try:
                if args.agent_command == "enroll":
                    res = agent.enroll(
                        collector_url=args.collector,
                        code=args.code,
                        host_id=args.host,
                        ca_cert_path=args.ca_cert,
                        cert_pin_sha256=args.cert_pin,
                        dry_run=args.dry_run,
                    )
                    prefix = "[DRY-RUN] " if args.dry_run else ""
                    _emit(
                        res,
                        f"{prefix}[+] Agente enrolado em {res['collector_url']} (host_id={res.get('host_id', '-')})",
                        args.json,
                    )
                    sys.exit(EXIT_OK)
                elif args.agent_command == "run":
                    if args.once:
                        res = agent.run_once(send_heartbeat=True)
                        _emit(
                            res,
                            f"[+] Ciclo único do agente concluído: file={res['file_events_collected']} recon={res['recon_bursts_collected']}",
                            args.json,
                        )
                        sys.exit(EXIT_OK if res["ok"] else EXIT_CHECK_FAILED)
                    res = agent.run_forever(
                        poll_interval=args.interval,
                        heartbeat_interval=args.heartbeat_interval,
                    )
                    _emit(res, f"[-] Agente encerrado após {res['cycles']} ciclo(s).", args.json)
                    sys.exit(EXIT_OK)
            finally:
                agent.close()

        elif args.command == "doctor":
            report = run_doctor(
                db_path=Path(args.db) if args.db else None,
                collector_url=args.collector,
                host_id=args.host,
                state_dir=Path(args.state_dir) if args.state_dir else None,
            )
            _emit(report, format_doctor_report(report), args.json)
            sys.exit(int(report["exit_code"]))

        elif args.command == "selftest":
            res = run_selftest(
                collector_url=args.collector,
                db_path=Path(args.db) if args.db else None,
                state_dir=Path(args.state_dir) if args.state_dir else None,
                enroll_code=args.code,
                dry_run=args.dry_run,
            )
            _emit(res, format_selftest_report(res), args.json)
            sys.exit(int(res["exit_code"]))

        else:
            as_json = getattr(args, "json", False)
            dry_run = getattr(args, "dry_run", False)
            prefix = "[DRY-RUN] " if dry_run else ""
            _emit(
                {"ok": True, "command": args.command, "dry_run": dry_run, "status": "pending_core_module"},
                f"{prefix}[+] Subcomando '{args.command}' validado (aguardando integração do módulo core).",
                as_json,
            )
            sys.exit(EXIT_OK)

    except ValueError as exc:
        print(f"[RECUSADO POR POLÍTICA] {exc}", file=sys.stderr)
        sys.exit(EXIT_POLICY_REFUSED)
    except RuntimeError as exc:
        print(f"[FALHA DE VERIFICAÇÃO] {exc}", file=sys.stderr)
        sys.exit(EXIT_CHECK_FAILED)
    except Exception as exc:
        print(f"[ERRO] {exc}", file=sys.stderr)
        sys.exit(EXIT_USAGE_ERROR)


if __name__ == "__main__":
    main()
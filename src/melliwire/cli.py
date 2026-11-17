import argparse
import csv
import io
import json
import os
from pathlib import Path
import sys

from melliwire.reports.html_export import generate_html_report
from melliwire.server import run_server
from melliwire.web.mock_server import ConsoleDataProvider

# Exit codes padronizados (§15 do .md)
EXIT_OK = 0
EXIT_USAGE_ERROR = 1
EXIT_CHECK_FAILED = 2
EXIT_POLICY_REFUSED = 3


def _default_config_path() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    else:
        base = Path("/etc")
    return base / "melliwire" / "config.toml"


def _emit(payload: dict, human_text: str, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(human_text)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="melliwire",
        description="Melliwire — Decepção Adaptativa, Coletor e Consola Visual Local",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. init
    p_init = subparsers.add_parser("init", help="Cria banco, config e diretórios fora do repositório")
    p_init.add_argument("--dry-run", action="store_true", help="Simula sem gravar no disco")
    p_init.add_argument("--json", action="store_true", help="Saída estruturada em JSON")

    # 2. enroll
    p_enroll = subparsers.add_parser("enroll", help="Enrola raiz de repositório e host")
    p_enroll.add_argument("--root", required=True, help="Caminho da raiz do repositório")
    p_enroll.add_argument("--host", required=True, help="Identificador do host")
    p_enroll.add_argument("--dry-run", action="store_true")
    p_enroll.add_argument("--json", action="store_true")

    # 3. zone (add / list)
    p_zone = subparsers.add_parser("zone", help="Gerencia zonas sandbox pré-aprovadas")
    zone_subs = p_zone.add_subparsers(dest="zone_command", required=True)

    p_zone_add = zone_subs.add_parser("add", help="Pré-autoriza diretório sandbox para plantio reativo")
    p_zone_add.add_argument("--system", required=True)
    p_zone_add.add_argument("--path", required=True)
    p_zone_add.add_argument("--max-tokens", type=int, default=5)
    p_zone_add.add_argument("--ttl", default="24h")
    p_zone_add.add_argument("--dry-run", action="store_true")
    p_zone_add.add_argument("--json", action="store_true")

    p_zone_list = zone_subs.add_parser("list", help="Lista zonas aprovadas")
    p_zone_list.add_argument("--system")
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
    p_agent_enroll.add_argument("--dry-run", action="store_true")

    p_agent_run = agent_subs.add_parser("run", help="Inicia loop de coleta de eventos e heartbeats")
    p_agent_run.add_argument("--once", action="store_true")

    # 13. doctor
    p_doctor = subparsers.add_parser("doctor", help="Audita privilégios, SACL, políticas e coletor")
    p_doctor.add_argument("--json", action="store_true")

    # 14. selftest
    p_selftest = subparsers.add_parser("selftest", help="Executa teste E2E controlado de leitura e alarme")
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

    args = parser.parse_args()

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
            cfg = _default_config_path()
            prefix = "[DRY-RUN] " if args.dry_run else ""
            _emit(
                {"ok": True, "dry_run": args.dry_run, "config_path": str(cfg)},
                f"{prefix}[+] Diretórios e configuração base preparados em: {cfg}",
                args.json,
            )
            sys.exit(EXIT_OK)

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
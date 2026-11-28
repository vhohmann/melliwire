"""Motor de Decepção Adaptativa do Melliwire (§4.3, §12.3 e §8 do plan_v3.md)."""

import json
import logging
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from melliwire.engine.planner import propose, wants_create
from melliwire.engine.planter import plant
from melliwire.collector import _iso, _now_utc, _parse_timestamp
from melliwire.db import ensure_schema, get_connection

logger = logging.getLogger("melliwire.adaptive")


class AdaptiveEngine:
    """Correlaciona sinais de recon e toques iniciais para disparar replantio em zonas pré-aprovadas (§4.3)."""

    def __init__(
        self,
        conn=None,
        db_path: str | Path | None = None,
        hmac_key: bytes = b"melliwire-secret-key",
        model_base_url: str | None = None,
        model_name: str | None = None,
        planner_client=None,
        max_workers: int = 1,
    ):
        self.conn = conn or get_connection(db_path)
        ensure_schema(self.conn)
        self.hmac_key = hmac_key
        self.model_base_url = model_base_url
        self.model_name = model_name
        self.planner_client = planner_client
        self.executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="adaptive-worker")
        self._lock = threading.RLock()

    def get_system_for_host(self, host_id: str) -> str | None:
        """Encontra o system_id associado ao host."""
        with self._lock:
            # 1. Tenta tabela system_hosts
            row = self.conn.execute("SELECT system_id FROM system_hosts WHERE host_id = ?", (host_id,)).fetchone()
            if row:
                return row["system_id"]
            # 2. Tenta approved_zones
            row = self.conn.execute("SELECT system_id FROM approved_zones WHERE host_id = ?", (host_id,)).fetchone()
            if row:
                return row["system_id"]
            # 3. Tenta tokens
            row = self.conn.execute("SELECT system_id FROM tokens WHERE host_id = ?", (host_id,)).fetchone()
            if row:
                return row["system_id"]
            # 4. Fallback para primeiro sistema cadastrado
            row = self.conn.execute("SELECT id FROM systems LIMIT 1").fetchone()
            return row["id"] if row else None

    def get_root_for_system(self, system_id: str) -> Path | None:
        """Obtém o caminho canônico da raiz do sistema."""
        with self._lock:
            row = self.conn.execute("SELECT root FROM systems WHERE id = ?", (system_id,)).fetchone()
            if row and row["root"]:
                return Path(row["root"])
        return None

    def get_active_zones(self, system_id: str, host_id: str | None = None) -> list[dict]:
        """Lista zonas pré-aprovadas ativas com cotas (§5, §8)."""
        with self._lock:
            if host_id:
                rows = self.conn.execute(
                    "SELECT * FROM approved_zones WHERE system_id = ? AND host_id = ? AND state = 'active'",
                    (system_id, host_id),
                ).fetchall()
                if rows:
                    return [dict(r) for r in rows]
            rows = self.conn.execute(
                "SELECT * FROM approved_zones WHERE system_id = ? AND state = 'active'",
                (system_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def _count_active_in_zone(self, zone_id: str) -> int:
        with self._lock:
            row_count = self.conn.execute(
                "SELECT COUNT(*) as cnt FROM tokens WHERE zone_id = ? AND state IN ('planting', 'planted')",
                (zone_id,),
            ).fetchone()
            return int(row_count["cnt"]) if row_count else 0

    def is_zone_eligible(self, zone: dict, now: datetime | None = None) -> bool:
        """Valida cooldown, teto máximo de tokens ativos e orçamento da zona (§5)."""
        now = now or _now_utc()
        now_epoch = now.timestamp()
        zone_id = zone["id"]

        with self._lock:
            # 1. Valida contagem máxima de tokens ativos
            if self._count_active_in_zone(zone_id) >= int(zone["max_tokens"]):
                return False

            # 2. Valida cooldown_seconds
            cooldown = int(zone["cooldown_seconds"])
            row_latest = self.conn.execute(
                "SELECT planted_at FROM tokens WHERE zone_id = ? ORDER BY planted_at DESC LIMIT 1",
                (zone_id,),
            ).fetchone()
            if row_latest and row_latest["planted_at"]:
                last_planted = _parse_timestamp(row_latest["planted_at"])
                if (now_epoch - last_planted.timestamp()) < cooldown:
                    return False

            return True

    def evaluate_and_plant(
        self,
        system_id: str,
        host_id: str,
        trigger_reason: str,
        trigger_data: dict,
        root: Path | None = None,
    ) -> list[str]:
        """Executa o ciclo completo de planejamento e plantio adaptativo (§4.3)."""
        zones = self.get_active_zones(system_id, host_id)
        if not zones:
            return []

        planted_ids: list[str] = []
        root = root or self.get_root_for_system(system_id)

        # Carrega o digest mais recente
        digest = {"holes": [], "languages": ["python"]}
        digest_id = None
        with self._lock:
            row_d = self.conn.execute(
                "SELECT id, payload_json FROM digests WHERE system_id = ? ORDER BY created_at DESC LIMIT 1",
                (system_id,),
            ).fetchone()
            if row_d:
                digest_id = row_d["id"]
                try:
                    digest = json.loads(row_d["payload_json"])
                except Exception:
                    pass

        now = _now_utc()
        now_str = _iso(now)

        for zone in zones:
            if not self.is_zone_eligible(zone, now):
                continue

            max_tokens = int(zone["max_tokens"])
            remaining_slots = max_tokens - self._count_active_in_zone(zone["id"])
            if remaining_slots <= 0:
                continue

            zone_prefix = (zone.get("path_prefix") or "").replace("\\", "/").strip("/")
            planted_in_zone = 0

            # Invoca o planejador oficial melliwire.engine.planner.propose
            extra_client = {"client": self.planner_client} if self.planner_client else {}
            try:
                with self._lock:
                    prop_id = propose(
                        self.conn,
                        system_id=system_id,
                        digest=digest,
                        digest_id=digest_id,
                        zone_id=zone["id"],
                        trigger={"reason": trigger_reason, "directory": zone_prefix, **trigger_data},
                        budget_remaining=zone.get("token_budget_hourly"),
                        base_url=self.model_base_url,
                        model=self.model_name,
                        **extra_client,
                    )
            except Exception as err:
                logger.warning("Falha no propose: %s", err)
                continue

            # Carrega as propostas geradas
            with self._lock:
                prop_row = self.conn.execute("SELECT payload_json FROM proposals WHERE id = ?", (prop_id,)).fetchone()
            if not prop_row:
                continue

            try:
                placements = json.loads(prop_row["payload_json"])
            except Exception:
                placements = []

            for item in placements:
                if planted_in_zone >= remaining_slots:
                    break
                if isinstance(item, dict) and not wants_create(item):
                    continue
                rel = (item.get("path") or "").replace("\\", "/").lstrip("/")
                filename = Path(rel).name
                if not filename:
                    continue
                if zone_prefix and not rel.startswith(zone_prefix + "/"):
                    rel = f"{zone_prefix}/{filename}"

                # Iscas automáticas de zona NUNCA são decoy (sempre local ou runtime_copy) (§4.3)
                kind = "runtime_copy" if trigger_reason == "lateral" else "local"
                plant_item = {
                    "path": rel,
                    "style": item.get("style", "env"),
                    "kind": kind,
                    "trigger_reason": trigger_reason,
                    "zone_id": zone["id"],
                    "host_id": host_id,
                    "suggested_name": item.get("suggested_name", ""),
                    "reason": item.get("reason", "Adaptive planting"),
                }

                # Tenta plantar em disco se a raiz existir
                if root and Path(root).exists():
                    try:
                        with self._lock:
                            token_id = plant(
                                self.conn,
                                system_id=system_id,
                                root=root,
                                item=plant_item,
                                approved=True,
                                hmac_key=self.hmac_key,
                                now=now,
                            )
                            self.conn.execute(
                                """INSERT INTO audit_log (id, actor, action, object, detail, at)
                                   VALUES (?, 'system', 'plant', ?, ?, ?)""",
                                (
                                    str(secrets.token_hex(8)),
                                    token_id,
                                    f"Plantio adaptativo na zona {zone['id']} (trigger: {trigger_reason})",
                                    now_str,
                                ),
                            )
                            self.conn.commit()
                        planted_ids.append(token_id)
                        planted_in_zone += 1
                    except Exception as err:
                        logger.warning("Planter recusou placement %s: %s", rel, err)
                else:
                    # Modo mock / sem disco físico: registra diretamente o token reativo com TTL
                    token_id = secrets.token_hex(16).upper()
                    ttl_seconds = int(zone.get("ttl_seconds") or 0)
                    expires_at = _iso(now + timedelta(seconds=ttl_seconds)) if ttl_seconds > 0 else None
                    fallback_path = str(Path(zone["path_prefix"]) / filename) if zone.get("path_prefix") else filename
                    try:
                        with self._lock:
                            self.conn.execute(
                                """INSERT INTO tokens (
                                    id, system_id, host_id, zone_id, origin, kind, path, sha256,
                                    style, secret_hmac, callback_host, state, planted_at, expires_at
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'planted', ?, ?)""",
                                (
                                    token_id,
                                    system_id,
                                    host_id,
                                    zone["id"],
                                    "recon_triggered" if trigger_reason == "recon" else "lateral_triggered",
                                    kind,
                                    fallback_path,
                                    secrets.token_hex(32),
                                    plant_item["style"],
                                    secrets.token_hex(32),
                                    now_str,
                                    expires_at,
                                ),
                            )
                            self.conn.commit()
                        planted_ids.append(token_id)
                        planted_in_zone += 1
                    except Exception as err:
                        logger.warning("Falha ao registrar token reativo em modo fallback (%s): %s", fallback_path, err)

        return planted_ids

    def _run_for_host(self, host_id: str, trigger_reason: str, trigger_data: dict, root: Path | None) -> None:
        try:
            system_id = self.get_system_for_host(host_id)
            if not system_id:
                return
            self.evaluate_and_plant(
                system_id=system_id,
                host_id=host_id,
                trigger_reason=trigger_reason,
                trigger_data=trigger_data,
                root=root,
            )
        except Exception:
            logger.exception("Erro inesperado no worker adaptativo (%s)", trigger_reason)

    def on_recon(self, host_id: str, trigger: dict, root: Path | None = None) -> None:
        """Gatilho acionado ao receber recon_burst no Coletor (§12.3)."""
        self.executor.submit(
            self._run_for_host,
            host_id=host_id,
            trigger_reason="recon",
            trigger_data=trigger,
            root=root,
        )

    def on_file_access(self, host_id: str, token_id: str | None, kind: str, root: Path | None = None) -> None:
        """Gatilho acionado no primeiro toque em isca (expansão lateral) (§4.3, §12.3)."""
        self.executor.submit(
            self._run_for_host,
            host_id=host_id,
            trigger_reason="lateral",
            trigger_data={"token_id": token_id, "kind": kind},
            root=root,
        )

    def shutdown(self) -> None:
        """Encerra a thread pool do motor adaptativo."""
        self.executor.shutdown(wait=False)
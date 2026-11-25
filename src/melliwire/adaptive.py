"""Motor de Decepção Adaptativa do Melliwire (§4.3, §12.3 e §8 do plan_v3.md)."""

import json
import logging
import os
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from honeywire.planner import propose, wants_create
from honeywire.planter import plant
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
        max_workers: int = 2,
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

    def is_zone_eligible(self, zone: dict, now: datetime | None = None) -> bool:
        """Valida cooldown, teto máximo de tokens ativos e orçamento da zona (§5)."""
        now = now or _now_utc()
        now_epoch = now.timestamp()
        zone_id = zone["id"]

        with self._lock:
            # 1. Valida contagem máxima de tokens ativos
            row_count = self.conn.execute(
                "SELECT COUNT(*) as cnt FROM tokens WHERE zone_id = ? AND state IN ('planting', 'planted')",
                (zone_id,),
            ).fetchone()
            active_count = row_count["cnt"] if row_count else 0
            if active_count >= int(zone["max_tokens"]):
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

        planted_ids = []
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

            zone_prefix = zone["path_prefix"].replace("\\", "/").strip("/")

            # Invoca o planejador oficial honeywire.planner.propose
            extra_client = {"client": self.planner_client} if self.planner_client else {}
            try:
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
                if isinstance(item, dict) and not wants_create(item):
                    continue
                rel = item.get("path", "").replace("\\", "/").lstrip("/")
                if not rel.startswith(zone_prefix + "/"):
                    rel = f"{zone_prefix}/{Path(rel).name}"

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
                        token_id = plant(
                            self.conn,
                            system_id=system_id,
                            root=root,
                            item=plant_item,
                            approved=True,
                            hmac_key=self.hmac_key,
                            now=now,
                        )
                        planted_ids.append(token_id)
                        with self._lock:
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
                    except Exception as err:
                        logger.debug("Planter recusou placement: %s", err)
                else:
                    # Modo mock / sem disco físico: registra diretamente o token reativo
                    token_id = secrets.token_hex(16).upper()
                    with self._lock:
                        self.conn.execute(
                            """INSERT INTO tokens (
                                id, system_id, host_id, zone_id, origin, kind, path, sha256,
                                style, secret_hmac, callback_host, state, planted_at, expires_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'planted', ?, NULL)""",
                            (
                                token_id,
                                system_id,
                                host_id,
                                zone["id"],
                                "recon_triggered" if trigger_reason == "recon" else "lateral_triggered",
                                kind,
                                str(Path(zone["path_prefix"]) / Path(rel).name),
                                secrets.token_hex(32),
                                plant_item["style"],
                                secrets.token_hex(32),
                                now_str,
                            ),
                        )
                        self.conn.commit()
                    planted_ids.append(token_id)

                # Respeita o teto da zona
                if len(planted_ids) >= int(zone["max_tokens"]):
                    break

        return planted_ids

    def on_recon(self, host_id: str, trigger: dict, root: Path | None = None) -> None:
        """Gatilho acionado ao receber recon_burst no Coletor (§12.3)."""
        system_id = self.get_system_for_host(host_id)
        if not system_id:
            return
        self.executor.submit(
            self.evaluate_and_plant,
            system_id=system_id,
            host_id=host_id,
            trigger_reason="recon",
            trigger_data=trigger,
            root=root,
        )

    def on_file_access(self, host_id: str, token_id: str | None, kind: str, root: Path | None = None) -> None:
        """Gatilho acionado no primeiro toque em isca (expansão lateral) (§4.3, §12.3)."""
        system_id = self.get_system_for_host(host_id)
        if not system_id:
            return
        self.executor.submit(
            self.evaluate_and_plant,
            system_id=system_id,
            host_id=host_id,
            trigger_reason="lateral",
            trigger_data={"token_id": token_id, "kind": kind},
            root=root,
        )

    def shutdown(self) -> None:
        """Encerra a thread pool do motor adaptativo."""
        self.executor.shutdown(wait=False)

"""Triagem local de eventos, deduplicação em janela curta e agregação de reconhecimento (§10.6, §11).

Python 3.12+ standard library only (zero third-party runtime dependencies).
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from typing import Any

from melliwire.agent.path_norm import is_under_roots, normalize_path, parent_directory

DEFAULT_DENYLIST_PROCESSES: frozenset[str] = frozenset({
    "msmpeng.exe",
    "mssense.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "backup.exe",
    "wbengine.exe",
    "vssvc.exe",
    "tiworker.exe",
    "system",
    "svchost.exe",
    "updatedb",
    "mlocate",
    "plocate",
    "clamd",
    "clamscan",
    "rsync",
    "restic",
    "borg",
})

SYSTEM_PIDS: frozenset[int] = frozenset({0, 4})
SYSTEM_SIDS: frozenset[str] = frozenset({"s-1-5-18"})
SYSTEM_USERNAMES: frozenset[str] = frozenset({"system", "nt authority\\system"})


def _now_iso(epoch: float | None = None) -> str:
    dt = (
        datetime.fromtimestamp(epoch, timezone.utc)
        if epoch is not None
        else datetime.now(timezone.utc)
    )
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_event_timestamp(val: Any) -> float | None:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        try:
            return float(s)
        except ValueError:
            return None


def _process_basename(process_name: str | None) -> str:
    if not process_name:
        return ""
    cleaned = process_name.strip().replace("\\", "/")
    if not cleaned or cleaned == "-":
        return ""
    return cleaned.rsplit("/", 1)[-1].lower()


def _canonical_mask(access_mask: str | int | None, fallback_kind: str | None) -> str:
    if access_mask is not None:
        s = str(access_mask).strip()
        if s and s != "-":
            try:
                val = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
                return hex(val)
            except ValueError:
                return s.lower()
    return (fallback_kind or "").strip().lower()


def _normalize_denylist(processes: Iterable[str] | None) -> frozenset[str]:
    source = DEFAULT_DENYLIST_PROCESSES if processes is None else processes
    normalized: set[str] = set()
    for item in source:
        base = _process_basename(item)
        if base:
            normalized.add(base)
    return frozenset(normalized)


def _matches_denylist(proc_basename: str, denylist: frozenset[str]) -> bool:
    if not proc_basename:
        return False
    if proc_basename in denylist:
        return True
    stem = proc_basename.removesuffix(".exe")
    for entry in denylist:
        if stem == entry.removesuffix(".exe"):
            return True
    return False


class LocalEventTriager:
    """Triagem local e deduplicação em janela curta no agente (§10.6).

    Regras de segurança:
    - NUNCA suprime processos da denylist, `ProcessName` vazio ou PID de sistema (0/4):
      apenas marca `low_priority=True`, `denylist_match` e `triage_note` para que o
      Collector registre em severidade baixa.
    - Eventos `blind` nunca são rebaixados para severidade baixa nem deduplicados.
    - Deduplicação local por `(token_id, process_id_or_name, access_mask)` na janela
      configurada (padrão 5 s).
    """

    def __init__(
        self,
        *,
        denylist_processes: Iterable[str] | None = None,
        dedupe_window_seconds: float = 5.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.denylist: frozenset[str] = _normalize_denylist(denylist_processes)
        self.dedupe_window_seconds: float = max(0.0, float(dedupe_window_seconds))
        self._clock: Callable[[], float] = clock or time.monotonic
        self._seen: dict[tuple[str, str, str], float] = {}

    def triage(self, event: dict[str, Any]) -> dict[str, Any]:
        """Classifica prioridade/denylist sem suprimir o evento."""
        ev = dict(event)
        origin = (ev.get("origin") or "").lower()
        kind = (ev.get("kind") or "").lower()
        is_blind = origin == "blind" or kind == "blind"

        proc_raw = ev.get("process_name")
        proc_base = _process_basename(proc_raw if isinstance(proc_raw, str) else None)
        proc_id = ev.get("process_id")
        user_name = (ev.get("user_name") or "").strip().lower()
        user_sid = (ev.get("user_sid") or "").strip().lower()

        notes: list[str] = []
        denylist_match = False
        low_priority = False

        if not proc_base:
            low_priority = True
            notes.append("empty_process_name")

        if isinstance(proc_id, int) and not isinstance(proc_id, bool) and proc_id in SYSTEM_PIDS:
            low_priority = True
            notes.append(f"system_pid:{proc_id}")

        if user_sid in SYSTEM_SIDS or user_name in SYSTEM_USERNAMES:
            low_priority = True
            notes.append("system_account")

        if proc_base and _matches_denylist(proc_base, self.denylist):
            denylist_match = True
            low_priority = True
            notes.append(f"denylist_process:{proc_base}")

        if is_blind:
            # Eventos de cegueira/tampering mantêm severidade alta sempre (§12.3)
            ev["low_priority"] = False
            ev["denylist_match"] = denylist_match
            ev["triage_note"] = "; ".join(notes) if notes else None
            ev["severity"] = "high"
            return ev

        ev["low_priority"] = low_priority
        ev["denylist_match"] = denylist_match
        ev["triage_note"] = "; ".join(notes) if notes else None

        if low_priority:
            ev["severity"] = "low"
        elif not ev.get("severity"):
            ev["severity"] = "high" if kind in ("write", "delete", "tamper") else "medium"

        return ev

    def _dedupe_key(self, event: dict[str, Any]) -> tuple[str, str, str]:
        token_key = str(event.get("token_id") or event.get("object_name") or "").strip().lower()
        proc_id = event.get("process_id")
        if proc_id is not None and not isinstance(proc_id, bool):
            proc_key = f"pid:{proc_id}"
        else:
            proc_key = f"proc:{_process_basename(event.get('process_name'))}"
        mask_key = _canonical_mask(event.get("access_mask"), event.get("kind"))
        return (token_key, proc_key, mask_key)

    def _prune(self, now: float) -> None:
        if not self._seen:
            return
        cutoff = now - max(self.dedupe_window_seconds * 4.0, 60.0)
        expired = [k for k, ts in self._seen.items() if ts < cutoff]
        for k in expired:
            del self._seen[k]

    def is_duplicate(self, event: dict[str, Any], *, now: float | None = None) -> bool:
        """Verifica se o evento é duplicata dentro da janela curta e registra se não for."""
        origin = (event.get("origin") or "").lower()
        kind = (event.get("kind") or "").lower()
        if origin == "blind" or kind == "blind":
            return False

        if self.dedupe_window_seconds <= 0:
            return False

        ts = float(now) if now is not None else float(self._clock())
        self._prune(ts)

        key = self._dedupe_key(event)
        last_ts = self._seen.get(key)
        if last_ts is not None and (ts - last_ts) < self.dedupe_window_seconds:
            return True
        self._seen[key] = ts
        return False

    def process(self, event: dict[str, Any], *, now: float | None = None) -> dict[str, Any] | None:
        """Aplica triagem local (sem suprimir denylist/SYSTEM) e deduplicação em janela curta."""
        triaged = self.triage(event)
        if self.is_duplicate(triaged, now=now):
            return None
        return triaged

    def process_batch(
        self,
        events: Iterable[dict[str, Any]],
        *,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Processa um lote de eventos aplicando triagem e deduplicação local."""
        out: list[dict[str, Any]] = []
        for ev in events:
            result = self.process(ev, now=now)
            if result is not None:
                out.append(result)
        return out


class ReconAggregator:
    """Agregador local de reconhecimento (§10.6, §11).

    Agrupa falhas `access_denied`, `4625` (failed_logon), `EACCES` (-13) e `EPERM` (-1)
    por `(user_key, process_name, parent_directory)` em janela deslizante de `window_seconds`.
    Emite um evento resumido `recon_burst` compatível com `Collector.handle_ingest_recon`
    APENAS quando o contador atinge `threshold` (>= 3 em 30 s por padrão), limpando o
    bucket após emissão para evitar inundação.
    """

    def __init__(
        self,
        threshold: int = 3,
        window_seconds: float = 30.0,
        *,
        clock: Callable[[], float] | None = None,
        enrolled_roots: list[str] | None = None,
        norm_kwargs: dict[str, Any] | None = None,
        max_sample_events: int = 5,
    ) -> None:
        if threshold < 1:
            raise ValueError("threshold deve ser >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds deve ser > 0")
        self.threshold = int(threshold)
        self.window_seconds = float(window_seconds)
        self._clock = clock
        self.enrolled_roots = list(enrolled_roots) if enrolled_roots is not None else None
        self._norm_kwargs = dict(norm_kwargs) if norm_kwargs else {}
        self.max_sample_events = max(1, int(max_sample_events))
        self._buckets: dict[tuple[str, str, str], deque[tuple[float, dict[str, Any]]]] = {}

    @staticmethod
    def is_recon_event(event: dict[str, Any]) -> bool:
        if event.get("is_recon_failure") is True:
            return True
        if (event.get("origin") or "").lower() == "recon":
            return True
        if (event.get("kind") or "").lower() in ("access_denied", "failed_logon", "recon_failure"):
            return True
        if event.get("event_id") == 4625:
            return True
        if event.get("exit_code") in (-13, -1):
            return True
        return False

    def _resolve_timestamp(self, event: dict[str, Any], now: float | None) -> float:
        if now is not None:
            return float(now)
        if self._clock is not None:
            return float(self._clock())
        parsed = _parse_event_timestamp(event.get("occurred_at"))
        if parsed is not None:
            return parsed
        return time.time()

    def _resolve_directory(self, event: dict[str, Any]) -> str:
        explicit_dir = event.get("directory")
        if explicit_dir and isinstance(explicit_dir, str) and explicit_dir.strip():
            return normalize_path(explicit_dir, **self._norm_kwargs) or explicit_dir.strip()
        obj = event.get("object_name")
        if obj and isinstance(obj, str) and obj.strip():
            return parent_directory(obj, **self._norm_kwargs)
        # Falha de logon (4625) sem ObjectName associado
        return "/logon"

    @staticmethod
    def _resolve_user_key(event: dict[str, Any]) -> str:
        sid = (event.get("user_sid") or "").strip()
        uname = (event.get("user_name") or "").strip()
        if sid and sid.upper() != "S-1-0-0":
            return sid.lower()
        if uname:
            return uname.lower()
        if sid:
            return sid.lower()
        return "unknown"

    @staticmethod
    def _resolve_process_key(event: dict[str, Any]) -> str:
        proc = (event.get("process_name") or "").strip().lower()
        return proc or "unknown"

    def _within_enrolled_roots(self, event: dict[str, Any]) -> bool:
        if self.enrolled_roots is None:
            return True
        obj = event.get("object_name")
        if not obj:
            # 4625 (failed logon) não possui caminho de arquivo; sempre elegível
            return event.get("event_id") == 4625 or (event.get("kind") or "").lower() == "failed_logon"
        return is_under_roots(obj, self.enrolled_roots, **self._norm_kwargs)

    @staticmethod
    def _summarize_sample(event: dict[str, Any]) -> dict[str, Any]:
        return {
            "event_id": event.get("event_id"),
            "event_record": event.get("event_record"),
            "kind": event.get("kind"),
            "object_name": event.get("object_name"),
            "status": event.get("status"),
            "sub_status": event.get("sub_status"),
            "exit_code": event.get("exit_code"),
            "remote_addr": event.get("remote_addr"),
            "occurred_at": event.get("occurred_at"),
        }

    def add(self, event: dict[str, Any], *, now: float | None = None) -> dict[str, Any] | None:
        """Registra uma falha de acesso/logon e emite `recon_burst` ao atingir o limiar."""
        if not self.is_recon_event(event):
            return None
        if not self._within_enrolled_roots(event):
            return None

        ts = self._resolve_timestamp(event, now)
        user_key = self._resolve_user_key(event)
        proc_key = self._resolve_process_key(event)
        directory = self._resolve_directory(event)
        bucket_key = (user_key, proc_key, directory)

        bucket = self._buckets.setdefault(bucket_key, deque())

        # Remove entradas fora da janela deslizante
        cutoff = ts - self.window_seconds
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()

        bucket.append((ts, event))

        if len(bucket) < self.threshold:
            return None

        events_in_burst = [ev for _, ev in bucket]
        last_ev = events_in_burst[-1]
        failure_count = len(events_in_burst)

        user_sid = last_ev.get("user_sid") or last_ev.get("user_name") or "unknown"
        user_name = last_ev.get("user_name") or ""
        process_name = last_ev.get("process_name") or ""
        process_id = last_ev.get("process_id")
        remote_addr = next(
            (ev.get("remote_addr") for ev in reversed(events_in_burst) if ev.get("remote_addr")),
            None,
        )
        occurred_at = last_ev.get("occurred_at") or _now_iso(ts)
        sample_events = [
            self._summarize_sample(ev) for ev in events_in_burst[-self.max_sample_events :]
        ]

        # Limpa o bucket após emitir para não inundar o coletor a cada falha subsequente
        bucket.clear()

        return {
            "origin": "recon",
            "kind": "recon_burst",
            "severity": "low",
            "user_sid": user_sid,
            "user_name": user_name,
            "process_name": process_name,
            "process_id": process_id,
            "directory": directory,
            "failure_count": failure_count,
            "occurred_at": occurred_at,
            "remote_addr": remote_addr,
            "sample_events": sample_events,
        }

    def add_batch(
        self,
        events: Iterable[dict[str, Any]],
        *,
        now: float | None = None,
    ) -> list[dict[str, Any]]:
        """Processa lote de eventos e retorna todos os `recon_burst` disparados."""
        emitted: list[dict[str, Any]] = []
        for ev in events:
            burst = self.add(ev, now=now)
            if burst is not None:
                emitted.append(burst)
        return emitted

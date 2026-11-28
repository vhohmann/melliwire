"""Agente de telemetria e auditoria nativa Windows/Linux do MelliWIRE (§10, §11)."""

from melliwire.agent.aggregator import DEFAULT_DENYLIST_PROCESSES, LocalEventTriager, ReconAggregator
from melliwire.agent.host_agent import (
    AGENT_VERSION,
    CollectorClient,
    HostAgent,
    build_tls_context,
    load_watch_manifest,
    save_watch_manifest,
    validate_collector_url,
)
from melliwire.agent.linux_audit import InotifyFallbackWatcher, LinuxAuditManager
from melliwire.agent.parsers import (
    EventRecordBookmark,
    FileOffsetBookmark,
    NormalizedEvent,
    parse_auditd_lines,
    parse_windows_events_xml,
)
from melliwire.agent.path_norm import (
    build_dos_device_map,
    is_under_roots,
    match_inventory_path,
    normalize_path,
)
from melliwire.agent.windows_sacl import (
    FILE_SYSTEM_AUDIT_GUID,
    MIN_SACL_MASK,
    AuditPolicyManager,
    WindowsSaclManager,
)

__all__ = [
    "AGENT_VERSION",
    "AuditPolicyManager",
    "CollectorClient",
    "DEFAULT_DENYLIST_PROCESSES",
    "EventRecordBookmark",
    "FILE_SYSTEM_AUDIT_GUID",
    "FileOffsetBookmark",
    "HostAgent",
    "InotifyFallbackWatcher",
    "LinuxAuditManager",
    "LocalEventTriager",
    "MIN_SACL_MASK",
    "NormalizedEvent",
    "ReconAggregator",
    "WindowsSaclManager",
    "build_dos_device_map",
    "build_tls_context",
    "is_under_roots",
    "load_watch_manifest",
    "match_inventory_path",
    "normalize_path",
    "parse_auditd_lines",
    "parse_windows_events_xml",
    "save_watch_manifest",
    "validate_collector_url",
]

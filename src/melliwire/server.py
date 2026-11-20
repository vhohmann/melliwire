"""Orquestrador do ThreadingHTTPServer unificado do Melliwire (§4.4, §12 e §13)."""

import http.server
import json
import logging
import secrets
import socketserver
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

from melliwire.adaptive import AdaptiveEngine
from melliwire.api import validate_bind_address
from melliwire.callback import CallbackServer, extract_token_and_path
from melliwire.collector import Collector
from melliwire.db import Database, ensure_schema, get_connection
from melliwire.web.mock_server import ConsoleDataProvider, create_handler

logger = logging.getLogger("melliwire.server")


class ReusableThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Servidor HTTP concorrente multi-thread com reuso de socket."""

    allow_reuse_address = True
    daemon_threads = True


class MelliwireHandler(http.server.BaseHTTPRequestHandler):
    """Handler HTTP unificado: despacha CallbackServer, Collector e Consola Visual."""

    server_version = "Melliwire/1.0"

    def log_message(self, format, *args):
        # Evita poluir stdout nos testes
        pass

    @property
    def collector(self) -> Collector:
        return self.server.collector

    @property
    def callback_server(self) -> CallbackServer:
        return self.server.callback_server

    @property
    def console_handler_class(self):
        return self.server.console_handler_class

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _send_json_response(self, status: int, data: dict, headers: dict | None = None) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if headers:
            for k, v in headers.items():
                self.send_header(k, str(v))
        self.end_headers()
        self.wfile.write(body)

    def _send_raw_response(self, status: int, content_type: str, headers: dict, body_bytes: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))
        for k, v in headers.items():
            self.send_header(k, str(v))
        self.end_headers()
        self.wfile.write(body_bytes)

    def _dispatch(self, method: str):
        parsed = urlparse(self.path)
        path = parsed.path
        host_header = self.headers.get("Host", "")
        remote_addr = self.client_address[0] if self.client_address else "127.0.0.1"

        # 1. Roteamento de Callback (/t/<id>, /t/<id>/* e subdomínio <id>.<dominio>) (§13)
        token_id, subpath = extract_token_and_path(path, host_header)
        if token_id is not None or path.startswith("/t/"):
            body_bytes = self._read_body()
            status, ctype, resp_hdrs, resp_body = self.callback_server.handle_request(
                method=method,
                path=path,
                headers=dict(self.headers),
                body_bytes=body_bytes,
                remote_addr=remote_addr,
                host_header=host_header,
            )
            self._send_raw_response(status, ctype, resp_hdrs, resp_body)
            return

        # 2. Roteamento do Collector (/v1/*) (§12)
        if path.startswith("/v1/"):
            body_bytes = self._read_body()
            status, res_dict = self.collector.dispatch_request(
                method=method,
                path=path,
                headers=dict(self.headers),
                body_bytes=body_bytes,
                remote_addr=remote_addr,
            )
            self._send_json_response(status, res_dict)
            return

        # 3. Consola Visual / SPA e relatórios (/api/v1/* e /) (§14)
        if self.console_handler_class and hasattr(self.console_handler_class, f"do_{method}"):
            # O pedido já foi lido. Instanciar o handler de novo releria o socket.
            handler = self.console_handler_class.__new__(self.console_handler_class)
            handler.request = self.request
            handler.client_address = self.client_address
            handler.server = self.server
            handler.rfile = self.rfile
            handler.wfile = self.wfile
            handler.raw_requestline = self.raw_requestline
            handler.path = self.path
            handler.headers = self.headers
            handler.command = method
            handler.request_version = self.request_version
            handler.requestline = self.requestline
            handler.close_connection = True
            getattr(handler, f"do_{method}")()
            return

        self._send_json_response(404, {"error": "Rota nao encontrada."})

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def do_OPTIONS(self):
        self._dispatch("OPTIONS")


class BlindMonitor(threading.Thread):
    """Thread em background para verificar hosts blind periodicamente (§10.7)."""

    def __init__(self, collector: Collector, interval_seconds: float = 30.0, threshold_seconds: float = 90.0):
        super().__init__(daemon=True, name="BlindMonitor")
        self.collector = collector
        self.interval = interval_seconds
        self.threshold = threshold_seconds
        self._stop_event = threading.Event()

    def run(self):
        while not self._stop_event.is_set():
            try:
                self.collector.check_blind_hosts(threshold_seconds=self.threshold)
            except Exception as exc:
                logger.debug("Erro na checagem de blind hosts: %s", exc)
            self._stop_event.wait(self.interval)

    def stop(self):
        self._stop_event.set()


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    db_path: str | Path | None = None,
    webhook_url: str | None = None,
    webhook_secret: str | None = None,
    model_base_url: str | None = None,
    model_name: str | None = None,
    enable_blind_monitor: bool = True,
    enable_console: bool = True,
    mock: bool = False,
) -> ReusableThreadingServer:
    """Cria e configura instância unificada do ReusableThreadingServer (§4.4)."""
    conn = get_connection(db_path)
    ensure_schema(conn)
    db = Database.from_connection(conn, db_path=db_path, enforce_foreign_keys=False)

    adaptive_engine = AdaptiveEngine(
        conn=conn,
        model_base_url=model_base_url,
        model_name=model_name,
    )
    collector = Collector(
        conn=conn,
        db=db,
        webhook_url=webhook_url,
        webhook_secret=webhook_secret,
        adaptive_engine=adaptive_engine,
    )
    callback_server = CallbackServer(
        conn=conn,
        collector=collector,
        model_base_url=model_base_url,
        model_name=model_name,
    )

    server = ReusableThreadingServer((host, port), MelliwireHandler)
    server.conn = conn
    server.db = db
    server.collector = collector
    server.callback_server = callback_server
    server.adaptive_engine = adaptive_engine

    if enable_console:
        provider = ConsoleDataProvider(
            db_path=Path(db_path) if db_path else None,
            mock=mock,
            db=None if mock else db,
        )
        session_token = secrets.token_urlsafe(32)
        bound_port = server.server_address[1]
        server.console_provider = provider
        server.console_handler_class = create_handler(provider, session_token=session_token, port=bound_port)
        server.session_token = session_token
    else:
        server.console_provider = None
        server.console_handler_class = None
        server.session_token = None

    if enable_blind_monitor:
        monitor = BlindMonitor(collector)
        server.blind_monitor = monitor
        monitor.start()
    else:
        server.blind_monitor = None

    return server


def run_server(host: str = "127.0.0.1", port: int = 8787, db_path: str | Path | None = None, mock: bool = False) -> None:
    """Inicia o servidor e aguarda interrupção do operador (§15)."""
    validate_bind_address(host)
    server = create_server(host=host, port=port, db_path=db_path, mock=mock)
    print(f"[+] Servidor Melliwire ativo em http://{host}:{port}/")
    print("    - Rotas de Ingestao: /v1/enroll, /v1/heartbeat, /v1/ingest/*")
    print("    - Rotas de Decepcao: /t/<id>, /t/<id>/* e Host: <id>.<dominio>")
    if server.session_token:
        print(f"[!] Abra esta URL autenticada no navegador:\n    http://{host}:{port}/?token={server.session_token}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[-] Encerrando servidor Melliwire...")
    finally:
        if server.blind_monitor:
            server.blind_monitor.stop()
        server.adaptive_engine.shutdown()
        if getattr(server, "db", None) is not None:
            server.db.close()
        server.server_close()

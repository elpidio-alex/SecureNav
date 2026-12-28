"""Serveur HTTP(S) de production (cheroot), partagé par la console et le service."""

import ssl

from cheroot import errors
from cheroot.server import HeaderReader, HTTPConnection, HTTPRequest
from cheroot.ssl.builtin import BuiltinSSLAdapter
from cheroot.wsgi import Server

from middleware.config.settings import Settings
from middleware.core.middleware_app import FRAME_OVERHEAD, MiddlewareApp

HANDSHAKE_TIMEOUT = 5


class TLSAdapter(BuiltinSSLAdapter):
    """
    Reporte la négociation TLS dans les threads de travail.

    Par défaut, cheroot négocie dans son unique thread d'acceptation : un client
    muet suffirait à bloquer tous les autres.
    """

    def wrap(self, sock):
        try:
            return self.context.wrap_socket(
                sock, server_side=True, do_handshake_on_connect=False
            ), {}
        except OSError as e:
            raise errors.FatalSSLAlert(*e.args) from e


class StrictHeaderReader(HeaderReader):
    """Ignore X_Forwarded_For, que WSGI confondrait avec X-Forwarded-For."""

    def _allow_header(self, key_name: bytes) -> bool:
        return super()._allow_header(key_name) and b"_" not in key_name


class Request(HTTPRequest):
    header_reader = StrictHeaderReader()


class Connection(HTTPConnection):
    RequestHandlerClass = Request


class TLSConnection(Connection):
    def communicate(self):
        if not self.ssl_env:
            try:
                self.socket.settimeout(HANDSHAKE_TIMEOUT)
                self.socket.do_handshake()
                self.socket.settimeout(self.server.timeout)
            except OSError:  # délai dépassé, HTTP en clair, client parti…
                return False
            self.ssl_env = self.server.ssl_adapter.get_environ(self.socket)
        return super().communicate()


def create_server(settings: Settings | None = None) -> Server:
    settings = settings or Settings.load()
    app = MiddlewareApp(settings)
    app.start_periodic_analysis()
    server = Server(
        (settings.host, settings.port),
        app.flask,
        numthreads=settings.threads,
        request_queue_size=128,
        timeout=20,
        server_name="SecureNav",
        accepted_queue_size=settings.threads * 20,
    )
    server.max_request_header_size = 64 * 1024
    server.max_request_body_size = settings.max_body_bytes + FRAME_OVERHEAD
    server.ConnectionClass = Connection
    if settings.tls_enabled:
        adapter = TLSAdapter(str(settings.tls_cert_file), str(settings.tls_key_file))
        adapter.context.minimum_version = ssl.TLSVersion.TLSv1_2
        server.ssl_adapter = adapter
        server.ConnectionClass = TLSConnection
    server.error_log = lambda msg="", level=20, traceback=False: app.logs.write(
        "ERROR" if level >= 40 else "INFO", "Server", str(msg)[:300]
    )
    return server

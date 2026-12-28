"""
Service Windows du middleware (à lancer en administrateur) :

    python middleware_service.py --startup auto install
    python middleware_service.py start | stop | remove

Le serveur tourne dans le processus du service : s'il échoue, le service
s'arrête et Windows peut le relancer.
"""

import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import servicemanager  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402


class SecureNavService(win32serviceutil.ServiceFramework):
    _svc_name_ = "SecureNavMiddleware"
    _svc_display_name_ = "SecureNav Middleware"
    _svc_description_ = "Middleware de chiffrement applicatif SecureNav"

    def __init__(self, args):
        super().__init__(args)
        self._server = None
        self._stopping = False

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=15000)
        self._stopping = True
        if self._server:
            self._server.stop()

    def SvcDoRun(self):
        os.chdir(BASE_DIR)
        from middleware.server import create_server

        try:
            self._server = create_server()
            self._server.prepare()
        except Exception as e:
            servicemanager.LogErrorMsg(f"SecureNav : démarrage impossible.\n{e}")
            raise
        if not self._stopping:
            self._server.serve()


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(SecureNavService)

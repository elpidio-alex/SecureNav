import sys
import os
import win32serviceutil
import win32service
import win32event
import subprocess

class SecureNavService(win32serviceutil.ServiceFramework):
    _svc_name_ = "SecureNavMiddleware"
    _svc_display_name_ = "SecureNav Middleware"
    _svc_description_ = "Middleware de chiffrement SecureNav AES-256 + RSA-2048"

    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
        self.process = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        if self.process:
            self.process.terminate()
        win32event.SetEvent(self.hWaitStop)

    def SvcDoRun(self):
        os.chdir(r"C:\securenav")
        env = os.environ.copy()
        env["PYTHONPATH"] = r"C:\securenav"
        
        with open(r"C:\securenav\service_log.txt", "w") as log:
            self.process = subprocess.Popen(
                [sys.executable, r"C:\securenav\run_middleware.py"],
                cwd=r"C:\securenav",
                env=env,
                stdout=log,
                stderr=log
            )
        win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)

if __name__ == '__main__':
    win32serviceutil.HandleCommandLine(SecureNavService)
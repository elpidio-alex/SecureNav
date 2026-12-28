import sys
import os
import win32serviceutil
import win32service
import win32event
import subprocess

class SecureNavBackendService(win32serviceutil.ServiceFramework):
    _svc_name_ = "SecureNavBackend"
    _svc_display_name_ = "SecureNav Backend Test"
    _svc_description_ = "Backend de test SecureNav sur port 3000"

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
        self.process = subprocess.Popen(
            [sys.executable, "backend_test.py"],
            cwd=r"C:\securenav"
        )
        win32event.WaitForSingleObject(self.hWaitStop, win32event.INFINITE)

if __name__ == '__main__':
    win32serviceutil.HandleCommandLine(SecureNavBackendService)
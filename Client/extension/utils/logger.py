# =============================================================================
# logger.py — Journalisation locale de l'extension SecureNav
# =============================================================================

import logging
import os
from datetime import datetime

LOG_DIR = os.path.join(os.path.dirname(__file__), '..', 'logs')
LOG_FORMAT = '[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s'
DATE_FORMAT = '%Y-%m-%d %H:%M:%S'

class Logger:
    """
    Logger centralisé pour l'extension SecureNav.

    Attributs :
        __logger (logging.Logger) : instance du logger Python
        __name   (str)            : nom du composant
    """

    def __init__(self, component_name: str, level: int = logging.DEBUG):
        """
        Initialise le logger pour un composant donné.

        Paramètres :
            component_name (str) : nom du composant.
            level (int)          : niveau minimum de log.
        """
        self._name = component_name
        self._logger = logging.getLogger(f"SecureNav.{component_name}")
        self._logger.setLevel(level)
        if not self._logger.handlers:
            self._setup_handlers()

    def _setup_handlers(self):
        """Configure les handlers console et fichier."""
        formatter = logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT)
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        self._logger.addHandler(console_handler)
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            log_filename = f"securenav_{datetime.now().strftime('%Y%m%d')}.log"
            file_handler = logging.FileHandler(
                os.path.join(LOG_DIR, log_filename), encoding='utf-8'
            )
            file_handler.setFormatter(formatter)
            self._logger.addHandler(file_handler)
        except Exception:
            self._logger.warning("Impossible de créer le fichier de log.")

    def debug(self, message: str, **kwargs):
        self._logger.debug(self._format(message, **kwargs))

    def info(self, message: str, **kwargs):
        self._logger.info(self._format(message, **kwargs))

    def warning(self, message: str, **kwargs):
        self._logger.warning(self._format(message, **kwargs))

    def error(self, message: str, exception: Exception | None = None, **kwargs):
        if exception:
            message = f"{message} | {type(exception).__name__}: {exception}"
        self._logger.error(self._format(message, **kwargs))

    def critical(self, message: str, exception: Exception | None = None, **kwargs):
        if exception:
            message = f"{message} | {type(exception).__name__}: {exception}"
        self._logger.critical(self._format(message, **kwargs))

    def _format(self, message: str, **kwargs) -> str:
        if kwargs:
            extras = ' | '.join(f"{k}={v}" for k, v in kwargs.items())
            return f"{message} | {extras}"
        return message
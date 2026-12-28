"""Journal JSON du middleware, avec rotation. Aucun contenu métier n'y est écrit."""

import json
import logging
from collections import deque
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler

from middleware.config.settings import Settings


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class LogManager:
    def __init__(self, settings: Settings):
        settings.log_dir.mkdir(parents=True, exist_ok=True)
        self.path = settings.log_dir / "middleware.log"
        # Logger propre à l'instance : deux instances ne partagent pas leurs fichiers.
        self._logger = logging.Logger("SecureNav", settings.log_level)
        handlers = [
            RotatingFileHandler(
                self.path,
                maxBytes=settings.log_max_bytes,
                backupCount=settings.log_backup_count,
                encoding="utf-8",
            )
        ]
        if not settings.production:
            handlers.append(logging.StreamHandler())
        for handler in handlers:
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)

    def write(self, level: str, component: str, message: str, **details):
        entry = {"timestamp": utc_now(), "level": level, "component": component, "message": message}
        if details:
            entry["details"] = details
        # json.dumps échappe les retours à la ligne : pas d'injection de fausses entrées.
        line = json.dumps(entry, ensure_ascii=False, default=str)
        self._logger.log(getattr(logging, level), line)

    def info(self, component: str, message: str, **details):
        self.write("INFO", component, message, **details)

    def error(self, component: str, message: str, **details):
        self.write("ERROR", component, message, **details)

    def security(self, event: str, **details):
        self.write("WARNING", "Security", event, **details)

    def recent(self, count: int = 100) -> list[dict]:
        entries = []
        try:
            with open(self.path, encoding="utf-8", errors="replace") as f:
                lines = deque(f, maxlen=count)
        except FileNotFoundError:
            return []
        for line in lines:
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
        return entries

    def close(self):
        for handler in list(self._logger.handlers):
            self._logger.removeHandler(handler)
            handler.close()

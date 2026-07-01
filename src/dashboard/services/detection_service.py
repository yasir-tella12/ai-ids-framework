import time
from src.dashboard.services.status_service import StatusService


class DetectionService:

    logs    = []
    results = []

    # ── Public API ────────────────────────────────────────────────
    @classmethod
    def add_log(cls, message: str):
        """Called directly from detect.py during a run."""
        cls.logs.append(str(message))
        if len(cls.logs) > 500:
            cls.logs = cls.logs[-500:]

    # keep old name as alias so nothing breaks
    write_log = add_log

    @classmethod
    def add_result(cls, result: dict):
        """Called from detect.py classify_and_log() for every flow."""
        cls.results.append(result)
        if len(cls.results) > 2000:
            cls.results = cls.results[-2000:]

    @classmethod
    def clear(cls):
        cls.logs.clear()
        cls.results.clear()

    # kept for backward compat
    @classmethod
    def clear_results(cls):
        cls.results.clear()

    # ── Read endpoints ────────────────────────────────────────────
    @classmethod
    def get_logs(cls):
        return {"logs": cls.logs[-300:]}

    @classmethod
    def get_results(cls):
        return {"results": cls.results}

    @classmethod
    def get_status(cls):
        return StatusService.read()
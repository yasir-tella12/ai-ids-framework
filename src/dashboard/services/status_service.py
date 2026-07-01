# status_service.py
import json
from pathlib import Path

STATUS_FILE = Path("logs/status.json")


class StatusService:

    @staticmethod
    def read():

        if not STATUS_FILE.exists():

            return {
                "running": False,
                "progress": 0,
                "stage": "Idle",
                "elapsed": "00:00"
            }

        with open(STATUS_FILE, "r") as f:

            return json.load(f)

    @staticmethod
    def write(running, progress, stage, elapsed):

        with open(STATUS_FILE, "w") as f:

            json.dump(
                {
                    "running": running,
                    "progress": progress,
                    "stage": stage,
                    "elapsed": elapsed,
                },
                f,
                indent=4,
            )
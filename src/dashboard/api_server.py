from pathlib import Path
from fastapi import FastAPI, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.dashboard.services.detection_service import DetectionService
from src.dashboard.services.status_service import StatusService

ROOT      = Path(__file__).resolve().parents[2]
PLOTS_DIR = ROOT / "logs" / "plots"

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve plot images statically
if PLOTS_DIR.exists():
    app.mount("/plots", StaticFiles(directory=str(PLOTS_DIR)), name="plots")


# ── Request Models ─────────────────────────────────────────────────────────
class LiveRequest(BaseModel):
    interface: str
    duration:  int   = 60
    filter:    str   = ""

class FileRequest(BaseModel):
    input_path: str
    evaluate:   bool = False


# ── Helper — runs detection in background avoiding circular imports ─────────
def _run_detection(**kwargs):
    """Import detect lazily to avoid circular import at module load time."""
    DetectionService.clear()
    StatusService.write(running=True, progress=5, stage="Starting...", elapsed="00:00")
    try:
        from src.detect.detect import run_detection   # lazy import
        run_detection(**kwargs)
    except Exception as e:
        DetectionService.add_log(f"[ERROR] {e}")
        StatusService.write(running=False, progress=0, stage=f"Error: {e}", elapsed="00:00")


# ── Routes ─────────────────────────────────────────────────────────────────
@app.get("/")
def root():
    return {"message": "AI-IDS API running"}


@app.get("/status")
def status():
    """Model health + last run info."""
    model_ok  = (ROOT / "models" / "ids_model.pkl").exists()
    feats_ok  = (ROOT / "models" / "feature_names.pkl").exists()
    prep_ok   = (ROOT / "models" / "preprocess_info.pkl").exists()
    det_dir   = ROOT / "logs" / "detections"
    run_count = len(list(det_dir.glob("*.jsonl"))) if det_dir.exists() else 0
    return {
        "model_ready":   model_ok and feats_ok and prep_ok,
        "model_ok":      model_ok,
        "features_ok":   feats_ok,
        "preprocess_ok": prep_ok,
        "run_count":     run_count,
    }


@app.get("/detect/status")
def detect_status():
    return StatusService.read()


@app.get("/detect/logs")
def detect_logs():
    return DetectionService.get_logs()


@app.get("/detect/results")
def detect_results():
    return DetectionService.get_results()


@app.post("/detect/live")
def run_live(req: LiveRequest, bg: BackgroundTasks):
    bg.add_task(_run_detection, mode="live",
                interface=req.interface, duration=req.duration)
    return {"success": True, "message": "Live detection started"}


@app.post("/detect/test")
def run_test(bg: BackgroundTasks):
    bg.add_task(_run_detection, mode="test")
    return {"success": True, "message": "Test detection started"}


@app.post("/detect/file")
def run_file(req: FileRequest, bg: BackgroundTasks):
    bg.add_task(_run_detection, mode="file",
                input_path=req.input_path, evaluate=req.evaluate)
    return {"success": True, "message": "File detection started"}


@app.get("/charts")
def list_charts():
    if not PLOTS_DIR.exists():
        return []
    return sorted(f.name for f in PLOTS_DIR.glob("*.png"))
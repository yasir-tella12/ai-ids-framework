# detect.py
"""
detect.py — AI-IDS Detection Engine
Supports:
  --mode file  : classify flows from a CICFlowMeter-output CSV
  --mode live  : capture packets from a network interface, aggregate into
                 flows, extract CICFlowMeter-compatible features, classify
  --mode test  : auto-generate a test file covering all attack types and
                 run full evaluation

Output: logs/detections.jsonl  (one JSON record per classified flow)
"""

import argparse
import json
import logging
import warnings
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from src.dashboard.services.status_service import StatusService
from src.dashboard.services.detection_service import DetectionService



import joblib
import numpy as np
import pandas as pd
import time 
_runtime: dict = {}
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture import run_live_capture, run_pcap_capture

# ✅ define first
ROOT_DIR = Path(__file__).resolve().parents[2]

# ✅ then use it
sys.path.insert(0, str(ROOT_DIR / "src"))

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    f1_score,
)

warnings.filterwarnings("ignore")

# ─────────────────────────────────────────────
# PATHS
# ─────────────────────────────────────────────
ROOT_DIR        = Path(__file__).resolve().parents[2]
MODEL_PATH      = ROOT_DIR / "models" / "ids_model.pkl"
FEATURES_PATH   = ROOT_DIR / "models" / "feature_names.pkl"
PREPROCESS_PATH = ROOT_DIR / "models" / "preprocess_info.pkl"
LABELS_PATH     = ROOT_DIR / "config"  / "labels.json"
DATA_PATH       = ROOT_DIR / "data"    / "processed" / "cicids_features.csv"
TEST_FILE_PATH  = ROOT_DIR / "data"    / "processed" / "test_attacks.csv"
LOG_DIR         = ROOT_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
# NEW — unique file per run
def get_detection_log(label: str = "") -> Path:
    """
    Returns a unique detection log path for each run.
    Format: logs/detections/YYYYMMDD_HHMMSS_<label>.jsonl
    """
    ts        = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_label = label.replace(" ", "_").replace("\\", "").replace("/", "").replace(".", "_")
    filename  = f"{ts}_{safe_label}.jsonl" if safe_label else f"{ts}.jsonl"
    log_dir   = LOG_DIR / "detections"
    log_dir.mkdir(parents=True, exist_ok=True)
    return log_dir / filename

def _init_detection_log(label: str) -> Path:
    """Creates and sets a new detection log for this run."""
    global DETECTION_LOG
    DETECTION_LOG = get_detection_log(label)
    log.info(f"Detection log → {DETECTION_LOG}")
    return DETECTION_LOG

def get_report_log() -> Path:
    """Returns evaluation report path matching the current detection log."""
    return DETECTION_LOG.with_suffix(".txt")

# Default until a mode initialises it — overwritten by _init_detection_log() at runtime
DETECTION_LOG: Path = LOG_DIR / "detections" / "latest.jsonl"
REPORT_LOG:    Path = LOG_DIR / "detections" / "latest.txt"
# ─────────────────────────────────────────────
# CONSOLE LOGGER
# ─────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("IDS")

# ─────────────────────────────────────────────
# FLOW TIMEOUT (seconds) for live capture
# ─────────────────────────────────────────────
FLOW_TIMEOUT = 120


# ══════════════════════════════════════════════
# 1. LOAD ARTIFACTS
# ══════════════════════════════════════════════
def load_artifacts():
    log.info("Loading model artifacts ...")
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Model not found: {MODEL_PATH}")

    model          = joblib.load(MODEL_PATH)
    selected_feats = joblib.load(FEATURES_PATH)
    preprocess     = joblib.load(PREPROCESS_PATH)

    with open(LABELS_PATH) as f:
        label_map = json.load(f)

    log.info(f"Model loaded  |  {len(selected_feats)} features  |  {len(label_map)} classes")
    return model, selected_feats, preprocess, label_map

StatusService.write(
    True,
    15,
    "Loading AI model...",
    "00:02"
)


# ══════════════════════════════════════════════
# 2. PREPROCESSING
# ══════════════════════════════════════════════
LEAKAGE_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Variance",
]

def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    if {"Total Fwd Packets", "Total Backward Packets"}.issubset(df.columns):
        df["Fwd_Bwd_Packet_Ratio"] = (
            df["Total Fwd Packets"] / (df["Total Backward Packets"] + 1)
        )

    if {"Total Length of Fwd Packets", "Total Length of Bwd Packets"}.issubset(df.columns):
        df["Fwd_Bwd_Byte_Ratio"] = (
            df["Total Length of Fwd Packets"] / (df["Total Length of Bwd Packets"] + 1)
        )
        total_bytes = df["Total Length of Fwd Packets"] + df["Total Length of Bwd Packets"]
        if {"Total Fwd Packets", "Total Backward Packets"}.issubset(df.columns):
            total_packets = df["Total Fwd Packets"] + df["Total Backward Packets"]
            df["Bytes_Per_Packet"] = total_bytes / (total_packets + 1)

    if {"Max Packet Length", "Min Packet Length"}.issubset(df.columns):
        df["Packet_Size_Range"] = df["Max Packet Length"] - df["Min Packet Length"]

    if {"Active Mean", "Idle Mean"}.issubset(df.columns):
        df["Active_Idle_Ratio"] = df["Active Mean"] / (df["Idle Mean"] + 1)

    if {"Flow IAT Mean", "Flow IAT Std"}.issubset(df.columns):
        df["IAT_Burstiness"] = df["Flow IAT Std"] / (df["Flow IAT Mean"] + 1)

    if {"Packet Length Mean", "Packet Length Std"}.issubset(df.columns):
        df["Packet_Variability"] = df["Packet Length Std"] / (df["Packet Length Mean"] + 1)

    df = df.replace([np.inf, -np.inf], np.nan)
    return df


def preprocess_input(df: pd.DataFrame, selected_feats: list, preprocess: dict) -> pd.DataFrame:
    df = df.copy()
    df.columns = df.columns.str.strip()
    df = df.drop(columns=LEAKAGE_FEATURES, errors="ignore")
    df = engineer_features(df)

    skewed_cols = preprocess.get("skewed_cols_transformed", [])
    for col in skewed_cols:
        if col in df.columns:
            if (df[col] >= 0).all():
                df[col] = np.log1p(df[col])

    missing = [f for f in selected_feats if f not in df.columns]
    if missing:
        log.warning(f"{len(missing)} expected features missing — filling with 0.")
        for col in missing:
            df[col] = 0.0

    df = df[selected_feats].copy()
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.fillna(0)
    return df


# ══════════════════════════════════════════════
# 3. CLASSIFY + LOG (silent — no per-alert printing)
# ══════════════════════════════════════════════
def classify_and_log(
    df_features: pd.DataFrame,
    model,
    selected_feats: list,
    label_map: dict,
    meta: dict | None = None,
    mode: str = "file",
) -> tuple[list, list]:
    """
    Runs prediction. Writes every flow to detections.jsonl silently.
    Returns (predictions, confidences) for downstream evaluation.
    """

    if df_features.empty:
        log.warning("Empty feature frame — nothing to classify.")
        return [], []

    StatusService.write(
        running=True,
        progress=82,
        stage="Running AI detection...",
        elapsed="00:27",
    )
    DetectionService.add_log("Running AI detection...")

    infer_start = time.time()

    preds = model.predict(df_features[selected_feats])
    probas = model.predict_proba(df_features[selected_feats])

    infer_dur = time.time() - infer_start
    confidence = probas.max(axis=1)

    total = len(preds)

    _runtime["inference_duration_s"] = round(infer_dur, 4)
    _runtime["flows_classified"] = total
    _runtime["flows_per_second"] = round(total / max(infer_dur, 1e-9), 1)
    _runtime["avg_ms_per_flow"] = round(
        (infer_dur / max(total, 1)) * 1000,
        4,
    )

    StatusService.write(
        running=True,
        progress=92,
        stage="Generating alerts...",
        elapsed="00:31",
    )
    DetectionService.add_log("Generating alerts...")

    with open(DETECTION_LOG, "a") as logfile:

        for i, (pred, conf) in enumerate(zip(preds, confidence)):

            label = label_map.get(str(int(pred)), f"Unknown({pred})")
            is_benign = int(pred) == 0

            record = {
                "timestamp": datetime.utcnow().isoformat(),
                "mode": mode,
                "label_id": int(pred),
                "label_name": label,
                "confidence": round(float(conf), 4),
                "is_benign": is_benign,
            }

            if meta is not None:

                row_meta = {
                    k: v[i] if hasattr(v, "__getitem__") else v
                    for k, v in meta.items()
                }

                record.update(row_meta)

            DetectionService.add_result(
                {
                    "time": record["timestamp"],
                    "source_ip": record.get("src_ip", "N/A"),
                    "destination_ip": record.get("dst_ip", "N/A"),
                    "prediction": record["label_name"],
                    "confidence": record["confidence"],
                    "severity": _severity(record["label_id"]),
                }
            )
            
            DetectionService.add_log(
    f'{record["label_name"]} | '
    f'{record.get("src_ip","N/A")} → '
    f'{record.get("dst_ip","N/A")} | '
    f'{record["confidence"]:.2%}'
)

            logfile.write(json.dumps(record) + "\n")

    alerts = sum(1 for p in preds if int(p) != 0)

    log.info(
        f"Classification complete | {total} flows | {alerts} alerts | {total - alerts} benign"
    )

    log.info(f"✅ Detection log saved → {DETECTION_LOG}")
    DetectionService.add_log(
    f"Detection completed successfully. "
    f"{alerts} attack(s), {total - alerts} benign flow(s)."
)

    StatusService.write(
        running=False,
        progress=100,
        stage="Detection completed",
        elapsed="00:34",
    )

    return preds.tolist(), confidence.tolist()


def _severity(label_id: int) -> str:

    critical = {6, 11, 12, 14}
    high = {1, 2, 3, 4, 5}
    medium = {7, 10, -1}

    if label_id in critical:
        return "CRITICAL"

    if label_id in high:
        return "HIGH"

    if label_id in medium:
        return "MEDIUM"

    return "LOW"

# ══════════════════════════════════════════════
# 4. EVALUATION ENGINE
# ══════════════════════════════════════════════
def run_evaluation(preds: list, confidences: list, y_true: pd.Series, label_map: dict):
    """
    Full evaluation printed to terminal and saved to logs/evaluation_report.txt
    """
    def label_name(lid):
        return label_map.get(str(int(lid)), f"Unknown({lid})")

    report_lines = []

    def out(text=""):
        print(text)
        report_lines.append(str(text))

    def section(title):
        sep   = "═" * 62
        block = f"\n{sep}\n  {title}\n{sep}"
        print(block)
        report_lines.append(block)

    y_pred = np.array(preds)
    y_true = y_true.values
    confs  = np.array(confidences)

    # Align lengths
    n = min(len(y_pred), len(y_true))
    y_pred, y_true, confs = y_pred[:n], y_true[:n], confs[:n]

    # ── Header ──────────────────────────────
    out("=" * 62)
    out("  AI-IDS DETECTION — FULL EVALUATION REPORT")
    out(f"  Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    out("=" * 62)

    # ══ PART A — OPERATIONAL METRICS ════════
    section("PART A — OPERATIONAL METRICS")

    total    = len(y_pred)
    n_alerts = int((y_pred != 0).sum())
    n_benign = total - n_alerts

    out(f"\n  Total flows classified : {total}")
    out(f"  Alerts fired           : {n_alerts}  ({n_alerts/total:.1%})")
    out(f"  Benign (no alert)      : {n_benign}  ({n_benign/total:.1%})")

    out(f"\n  {'Severity':<12}  {'Count':>6}  {'%':>6}")
    out(f"  {'-'*12}  {'-'*6}  {'-'*6}")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        sev_ids = {
            "CRITICAL": {6, 11, 12, 14},
            "HIGH":     {1, 2, 3, 4, 5},
            "MEDIUM":   {7, 10, -1},
            "LOW":      set(),
        }[sev]
        cnt = sum(1 for p in y_pred if _severity(int(p)) == sev and int(p) != 0)
        pct = cnt / total * 100
        out(f"  {sev:<12}  {cnt:>6}  {pct:>5.1f}%")

    out(f"\n  {'Attack Type':<45}  {'Count':>6}  {'Avg Conf':>9}")
    out(f"  {'-'*45}  {'-'*6}  {'-'*9}")
    attack_mask = y_pred != 0
    if attack_mask.sum() > 0:
        attack_preds = y_pred[attack_mask]
        attack_confs = confs[attack_mask]
        unique_attacks = np.unique(attack_preds)
        rows = []
        for uid in unique_attacks:
            mask     = attack_preds == uid
            avg_conf = attack_confs[mask].mean()
            rows.append((label_name(uid), mask.sum(), avg_conf))
        for name, cnt, avg_c in sorted(rows, key=lambda x: -x[1]):
            out(f"  {name:<45}  {cnt:>6}  {avg_c:>8.2%}")

    out(f"\n  Confidence Distribution:")
    out(f"  {'Range':<12}  {'Count':>6}  {'%':>6}")
    out(f"  {'-'*12}  {'-'*6}  {'-'*6}")
    bins   = [0, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 1.01]
    labels = ["<50%", "50-60%", "60-70%", "70-80%", "80-90%", "90-95%", "95-100%"]
    for i, lbl in enumerate(labels):
        cnt = int(((confs >= bins[i]) & (confs < bins[i+1])).sum())
        out(f"  {lbl:<12}  {cnt:>6}  {cnt/total:>5.1%}")

    out(f"\n  Mean confidence   : {confs.mean():.2%}")
    out(f"  Median confidence : {np.median(confs):.2%}")
    out(f"  Min confidence    : {confs.min():.2%}")

    # ══ PART B — GROUND TRUTH EVALUATION ════
    section("PART B — GROUND TRUTH EVALUATION")

    acc     = accuracy_score(y_true, y_pred)
    bal_acc = balanced_accuracy_score(y_true, y_pred)
    mac_f1  = f1_score(y_true, y_pred, average="macro",    zero_division=0)
    wgt_f1  = f1_score(y_true, y_pred, average="weighted", zero_division=0)

    out(f"\n  Accuracy          : {acc:.4f}  ({acc:.2%})")
    out(f"  Balanced Accuracy : {bal_acc:.4f}")
    out(f"  Macro F1          : {mac_f1:.4f}")
    out(f"  Weighted F1       : {wgt_f1:.4f}")

    out(f"\n  Per-Class Classification Report:\n")
    unique_ids   = sorted(set(y_true.tolist() + y_pred.tolist()))
    target_names = [label_name(i) for i in unique_ids]
    out(classification_report(
        y_true, y_pred,
        labels=unique_ids,
        target_names=target_names,
        zero_division=0,
        digits=3,
    ))

    # ══ PART C — FALSE POSITIVE / NEGATIVE ══
    section("PART C — FALSE POSITIVE & FALSE NEGATIVE ANALYSIS")

    fp_mask  = (y_true == 0) & (y_pred != 0)
    fn_mask  = (y_true != 0) & (y_pred == 0)
    tp_count = int(((y_true != 0) & (y_pred != 0) & (y_true == y_pred)).sum())
    fp_count = int(fp_mask.sum())
    fn_count = int(fn_mask.sum())
    fp_rate  = fp_count / max((y_true == 0).sum(), 1) * 100
    fn_rate  = fn_count / max((y_true != 0).sum(), 1) * 100

    out(f"\n  True Positives  (attack correctly identified) : {tp_count}")
    out(f"  False Positives (benign flagged as attack)    : {fp_count}  ({fp_rate:.2f}% of benign)")
    out(f"  False Negatives (attack missed as benign)     : {fn_count}  ({fn_rate:.2f}% of attacks)")

    if fp_count > 0:
        out(f"\n  Benign misclassified as:")
        for lid, cnt in pd.Series(y_pred[fp_mask]).value_counts().items():
            out(f"    {label_name(lid):<40}  {cnt} times")

    if fn_count > 0:
        out(f"\n  Attacks missed (predicted BENIGN):")
        for lid, cnt in pd.Series(y_true[fn_mask]).value_counts().items():
            out(f"    {label_name(lid):<40}  {cnt} missed")

    # ══ PART D — PER-CLASS DETECTION RATE ═══
    section("PART D — PER-CLASS DETECTION RATE")

    out(f"\n  {'Attack Type':<45}  {'Total':>6}  {'Detected':>9}  {'Missed':>7}  {'Rate':>7}")
    out(f"  {'-'*45}  {'-'*6}  {'-'*9}  {'-'*7}  {'-'*7}")

    for lid in sorted(set(y_true.tolist())):
        if lid == 0:
            continue
        mask     = y_true == lid
        total_c  = mask.sum()
        detected = int(((y_true == lid) & (y_pred == lid)).sum())
        missed   = total_c - detected
        rate     = detected / total_c * 100 if total_c > 0 else 0
        flag     = " ⚠️" if rate < 80 else ""
        out(f"  {label_name(lid):<45}  {total_c:>6}  {detected:>9}  {missed:>7}  {rate:>6.1f}%{flag}")
    

    # ══ VERDICT ══════════════════════════════
    section("VERDICT")

    rows = [
        ("Macro F1",            f"{mac_f1:.3f}",   "✅" if mac_f1  > 0.80 else "⚠️"),
        ("Balanced Accuracy",   f"{bal_acc:.3f}",  "✅" if bal_acc > 0.75 else "⚠️"),
        ("False Negative Rate", f"{fn_rate:.2f}%", "✅" if fn_rate < 10   else "⚠️"),
        ("False Positive Rate", f"{fp_rate:.2f}%", "✅" if fp_rate < 5    else "⚠️"),
    ]

    # ══ RUNTIME METRICS ══════════════════════  ← add this block
    section("RUNTIME METRICS")

    rt_rows = [
        ("File read",       _runtime.get("file_read_duration_s",     0), "s"),
        ("Preprocessing",   _runtime.get("preprocessing_duration_s", 0), "s"),
        ("Model inference", _runtime.get("inference_duration_s",     0), "s"),
        ("Total duration",  _runtime.get("total_duration_s",         0), "s"),
        ("Flows classified",_runtime.get("flows_classified",         0), " flows"),
        ("Throughput",      _runtime.get("flows_per_second",         0), " flows/s"),
        ("Avg per flow",    _runtime.get("avg_ms_per_flow",          0), " ms"),
    ]

    out()
    out(f"  {'Metric':<25}  {'Value':>15}")
    out(f"  {'-'*25}  {'-'*15}")
    for name, val, unit in rt_rows:
        out(f"  {name:<25}  {str(val) + unit:>15}")

    all_pass = all(r[2] == "✅" for r in rows)
    out()
    if all_pass:
        out("  ✅ OVERALL: Detector performing well.")
    else:
        out("  ⚠️  OVERALL: Some metrics need attention — review flagged classes above.")

    # ── Save report ──────────────────────────
    report_path = get_report_log()
    with open(report_path, "w", encoding="utf-8") as f:
     f.write("\n".join(report_lines))
    out(f"\n  📄 Full report saved → {report_path}")


# ══════════════════════════════════════════════
# 5. TEST FILE GENERATOR
# ══════════════════════════════════════════════
TEST_SPLIT_PATH = ROOT_DIR / "data" / "processed" / "test_split.csv"

def generate_test_file(samples_per_class: int = 50) -> tuple[Path, pd.Series]:
    """
    Loads the exact test split saved by train_model.py.
    If test_split.csv does not exist, instructs user to re-run training.
    """
    if not TEST_SPLIT_PATH.exists():
        raise FileNotFoundError(
            "\n❌ test_split.csv not found.\n"
            "   Run training first to generate it:\n"
            "   python src/train/train_model.py\n"
            "   Then re-run detect.py --mode test."
        )

    log.info(f"✅ Loading training test split: {TEST_SPLIT_PATH.name}")
    log.info("   (Exact held-out data from train_model.py — no sampling)")

    df = pd.read_csv(TEST_SPLIT_PATH, low_memory=False)
    df.columns = df.columns.str.strip()

    if "Label" not in df.columns:
        raise Exception(
            "❌ Label column missing from test_split.csv.\n"
            "   Re-run train_model.py to regenerate the file."
        )

    log.info(f"   Rows    : {len(df)}")
    log.info(f"   Classes : {df['Label'].nunique()}")
    log.info("   Label distribution:")
    for label, count in df["Label"].value_counts().sort_index().items():
        log.info(f"     Label {label:>3} : {count} rows")

    return TEST_SPLIT_PATH, df["Label"].astype(int)

# ══════════════════════════════════════════════
# 6. FILE MODE
# ══════════════════════════════════════════════
def run_file_mode(csv_path: str, model, selected_feats, preprocess, label_map,
                  evaluate: bool = False, y_true=None):
    path = Path(csv_path)
    _init_detection_log(Path(csv_path).stem)
    if not path.exists():
        raise FileNotFoundError(f"Input CSV not found: {path}")

    log.info(f"[FILE MODE] Reading {path.name} ...")

    # Track file read time
    read_start = time.time()
    df = pd.read_csv(path, low_memory=False)
    _runtime["file_read_duration_s"] = round(time.time() - read_start, 4)
    log.info(f"Loaded {len(df)} rows, {df.shape[1]} columns")

    meta = {}
    for col in ["Src IP", "Dst IP", "Src Port", "Dst Port", "Protocol",
                "Source IP", "Destination IP"]:
        if col in df.columns:
            key = col.lower().replace(" ", "_")
            meta[key] = df[col].tolist()

    # Track preprocessing time
    preproc_start = time.time()
    df_proc = preprocess_input(df, selected_feats, preprocess)
    _runtime["preprocessing_duration_s"] = round(time.time() - preproc_start, 4)

    # Track total end-to-end time
    total_start = time.time()
    preds, confs = classify_and_log(
        df_proc, model, selected_feats, label_map,
        meta=meta, mode="file"
    )
    _runtime["total_duration_s"] = round(
        _runtime.get("file_read_duration_s", 0) +
        _runtime.get("preprocessing_duration_s", 0) +
        (time.time() - total_start),
        4
    )

    if evaluate and y_true is not None:
        run_evaluation(preds, confs, y_true, label_map)

    try:
        from visualize.visualize import generate_all_plots
        det_df = pd.read_json(DETECTION_LOG, lines=True)
        det_df = det_df[det_df["mode"] == "file"].reset_index(drop=True)
        n      = min(len(det_df), len(y_true))
        generate_all_plots(
            y_true       = y_true.values[:n],
            y_pred       = det_df["label_id"].astype(int).values[:n],
            confs        = det_df["confidence"].values[:n],
            runtime_dict = _runtime,
        )
    except Exception as e:
        log.warning(f"Visualization skipped: {e}")
        log.warning("Run standalone: python src/visualize/visualize.py")    


# ══════════════════════════════════════════════
# 7. TEST MODE
# ══════════════════════════════════════════════
def run_test_mode(model, selected_feats, preprocess, label_map):
    _init_detection_log("test_split") 
    print("\n" + "═" * 62)
    print("  AI-IDS TEST MODE")
    print("═" * 62)
    print("  This will:")
    print("  1. Load the exact test split from train_model.py")
    print("  2. Run detection on it")
    print("  3. Print a full evaluation report")
    print("═" * 62 + "\n")

    csv_path, y_true = generate_test_file()

    run_file_mode(str(csv_path), model, selected_feats, preprocess, label_map,
                  evaluate=True, y_true=y_true)
    run_file_mode(str(csv_path), model, selected_feats, preprocess, label_map,
                  evaluate=True, y_true=y_true)

    # ── Auto-generate visualizations ──────────
    try:
        from visualize.visualize import generate_all_plots
        det_df = pd.read_json(DETECTION_LOG, lines=True)
        det_df = det_df[det_df["mode"] == "file"].reset_index(drop=True)
        n      = min(len(det_df), len(y_true))
        generate_all_plots(
            y_true       = y_true.values[:n],
            y_pred       = det_df["label_id"].astype(int).values[:n],
            confs        = det_df["confidence"].values[:n],
            runtime_dict = _runtime,
        )
    except Exception as e:
        log.warning(f"Visualization skipped: {e}")
        log.warning("Run standalone: python src/visualize/visualize.py")
    
# ══════════════════════════════════════════════
# LIVE CAPTURE MODE (cicflowmeter)
# ══════════════════════════════════════════════
def run_live_mode_capture(
    interface: str,
    duration: int,
    model,
    selected_feats,
    preprocess,
    label_map,
):
    """
    Captures live traffic via cicflowmeter then classifies.
    """

    StatusService.write(
        running=True,
        progress=5,
        stage="Initializing detection...",
        elapsed="00:00",
    )

    _init_detection_log(f"live_{duration}s")

    log.info(f"[LIVE MODE] Starting {duration}s capture on {interface}...")

    StatusService.write(
        running=True,
        progress=30,
        stage="Capturing network traffic...",
        elapsed="00:05",
    )

    df_raw = run_live_capture(
        interface,
        duration,
        selected_feats,
    )

    if df_raw.empty:

        StatusService.write(
            running=False,
            progress=0,
            stage="No traffic captured",
            elapsed="00:00",
        )

        log.error(
            "No flows captured — check interface name and run as Administrator."
        )

        return

    # Extract metadata before preprocessing
    meta = {}

    for col in [
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
    ]:

        if col in df_raw.columns:
            meta[col] = df_raw[col].tolist()

    StatusService.write(
        running=True,
        progress=70,
        stage="Extracting features...",
        elapsed="00:22",
    )

    df_proc = preprocess_input(
        df_raw,
        selected_feats,
        preprocess,
    )

    StatusService.write(
        running=True,
        progress=78,
        stage="Preparing AI model...",
        elapsed="00:25",
    )

    classify_and_log(
        df_proc,
        model,
        selected_feats,
        label_map,
        meta=meta if meta else None,
        mode="live",
    )


# ══════════════════════════════════════════════
# PCAP MODE  (cicflowmeter)
# ══════════════════════════════════════════════
def run_pcap_mode(pcap_path: str, model, selected_feats,
                  preprocess, label_map):
                  
    _init_detection_log(Path(pcap_path).stem)
    """
    Processes a saved PCAP file through cicflowmeter then classifies.
    """
    log.info(f"[PCAP MODE] Processing {Path(pcap_path).name} ...")

    df_raw = run_pcap_capture(pcap_path, selected_feats)

    if df_raw.empty:
        log.error("No flows extracted from PCAP.")
        return

    meta = {}
    for col in ["src_ip", "dst_ip", "src_port", "dst_port", "protocol"]:
        if col in df_raw.columns:
            meta[col] = df_raw[col].tolist()

    df_proc = preprocess_input(df_raw, selected_feats, preprocess)
    classify_and_log(df_proc, model, selected_feats, label_map,
                     meta=meta if meta else None, mode="pcap")
    

# ══════════════════════════════════════════════
# INTERACTIVE MENU
# ══════════════════════════════════════════════
WIFI_INTERFACE = r"\Device\NPF_{5FB8D4AF-33DB-411C-93B0-1E2B39AF3E47}"
ETH_INTERFACE  = r"\Device\NPF_{95D4FDBF-CD68-4945-91B2-37230EBD11D3}"

KNOWN_INTERFACES = {
    "1": (WIFI_INTERFACE,  "WiFi 2"),
    "2": (ETH_INTERFACE,   "Ethernet 6"),
}

def interactive_menu(model, selected_feats, preprocess, label_map):
    """
    Prompts the user to choose a mode and enter configuration.
    Called when detect.py is run with no arguments.
    """
    while True:
        print("\n" + "═" * 52)
        print("  AI-IDS DETECTION ENGINE")
        print("═" * 52)
        print("  [1]  Test Mode    — evaluate on training test split")
        print("  [2]  File Mode    — classify a CICFlowMeter CSV")
        print("  [3]  Live Capture — capture from network interface")
        print("  [4]  PCAP Mode    — process a saved PCAP file")
        print("  [0]  Exit")
        print("═" * 52)

        choice = input("  Enter choice [0-4]: ").strip()

        if choice == "0":
            print("  Goodbye.")
            break

        elif choice == "1":
            run_test_mode(model, selected_feats, preprocess, label_map)

        elif choice == "2":
            path = input("\n  Path to CSV file: ").strip().strip('"')
            evaluate = input("  Run evaluation? [y/N]: ").strip().lower() == "y"
            y_true = None
            if evaluate:
                try:
                    df_gt = pd.read_csv(path, low_memory=False)
                    df_gt.columns = df_gt.columns.str.strip()
                    if "Label" in df_gt.columns:
                        y_true = df_gt["Label"].astype(int)
                    else:
                        log.warning("No Label column found — skipping evaluation.")
                        evaluate = False
                except Exception as e:
                    log.warning(f"Could not load ground truth: {e}")
                    evaluate = False
            run_file_mode(path, model, selected_feats, preprocess,
                          label_map, evaluate=evaluate, y_true=y_true)

        elif choice == "3":
            print("\n  Available interfaces:")
            for key, (iface, name) in KNOWN_INTERFACES.items():
                print(f"  [{key}]  {name:<12}  {iface}")
            print("  [M]  Manual entry")

            iface_choice = input("\n  Select interface: ").strip().upper()

            if iface_choice in KNOWN_INTERFACES:
                interface, iface_name = KNOWN_INTERFACES[iface_choice]
                log.info(f"Selected: {iface_name}")
            elif iface_choice == "M":
                interface = input("  Enter interface string: ").strip()
            else:
                print("  Invalid choice.")
                continue

            try:
                duration = int(input("  Capture duration in seconds [default=60]: ").strip() or "60")
            except ValueError:
                duration = 60

            run_live_mode_capture(interface, duration, model,
                                  selected_feats, preprocess, label_map)

        elif choice == "4":
            path = input("\n  Path to PCAP file: ").strip().strip('"')
            run_pcap_mode(path, model, selected_feats, preprocess, label_map)

        else:
            print("  Invalid choice — enter 0, 1, 2, 3 or 4.")

        input("\n  Press Enter to return to menu ...")


# ══════════════════════════════════════════════
# 12. ENTRY POINT
# ══════════════════════════════════════════════

def run_detection(
    mode="test",
    input_path=None,
    interface=None,
    duration=60,
    batch=20,
    evaluate=False,
):
    """
    Entry point for FastAPI and external callers.
    Reuses the existing detection pipeline.
    """

    model, selected_feats, preprocess, label_map = load_artifacts()

    log.info(f"Detection log → {DETECTION_LOG}")
    log.info("─" * 60)

    if mode == "test":
        return run_test_mode(
            model,
            selected_feats,
            preprocess,
            label_map,
        )

    elif mode == "file":
        if not input_path:
            raise ValueError("input_path is required for file mode")

        y_true = None

        if evaluate:
            df_gt = pd.read_csv(input_path, low_memory=False)
            df_gt.columns = df_gt.columns.str.strip()

            if "Label" in df_gt.columns:
                y_true = df_gt["Label"].astype(int)
            else:
                log.warning("Evaluation skipped: no Label column found.")

        return run_file_mode(
            input_path,
            model,
            selected_feats,
            preprocess,
            label_map,
            evaluate=evaluate,
            y_true=y_true,
        )

    elif mode == "live":
        if not interface:
            raise ValueError("interface is required for live mode")

        return run_live_mode_capture(
            interface,
            duration,
            model,
            selected_feats,
            preprocess,
            label_map,
        )

    elif mode == "pcap":
        if not input_path:
            raise ValueError("input_path is required for pcap mode")

        return run_pcap_mode(
            input_path,
            model,
            selected_feats,
            preprocess,
            label_map,
        )

    else:
        raise ValueError(f"Unsupported mode: {mode}")


def main():

    parser = argparse.ArgumentParser(
        description="AI-IDS Detection Engine",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument(
        "--mode",
        choices=["file", "live", "test", "pcap"],
        default=None,
        help=(
            "file : classify flows from a CICFlowMeter CSV\n"
            "live : capture from network interface (cicflowmeter)\n"
            "pcap : process a saved PCAP file (cicflowmeter)\n"
            "test : evaluate on training test split\n"
            "(omit --mode to launch interactive menu)"
        ),
    )

    parser.add_argument(
        "--input",
        type=str,
        default=None,
        help="[file/pcap] Path to CSV or PCAP file",
    )

    parser.add_argument(
        "--interface",
        type=str,
        default=None,
        help="[live] Network interface name",
    )

    parser.add_argument(
        "--duration",
        type=int,
        default=60,
        help="[live] Capture duration in seconds (default: 60)",
    )

    parser.add_argument(
        "--batch",
        type=int,
        default=20,
        help="[live] Flows per classification batch (default: 20)",
    )

    parser.add_argument(
        "--evaluate",
        action="store_true",
        help="[file] Run full evaluation if ground truth labels exist in CSV",
    )

    args = parser.parse_args()

    # Interactive mode
    if args.mode is None:

        model, selected_feats, preprocess, label_map = load_artifacts()

        log.info(f"Detection log → {DETECTION_LOG}")
        log.info("─" * 60)

        interactive_menu(
            model,
            selected_feats,
            preprocess,
            label_map,
        )

        return

    # CLI mode
    run_detection(
        mode=args.mode,
        input_path=args.input,
        interface=args.interface,
        duration=args.duration,
        batch=args.batch,
        evaluate=args.evaluate,
    )


if __name__ == "__main__":
    main()
"""
capture.py — AI-IDS Capture Engine
Handles cicflowmeter flow extraction from live interfaces and PCAP files.
Called by detect.py — not run directly.
"""

import logging
import time
import warnings
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")

log = logging.getLogger("CAPTURE")

# ─────────────────────────────────────────────
# PATHS
# ─────────────────────────────────────────────
ROOT_DIR    = Path(__file__).resolve().parents[2]
CAPTURE_DIR = ROOT_DIR / "data" / "captures"
CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

# ─────────────────────────────────────────────
# COLUMN MAPPING
# cicflowmeter snake_case → CICIDS2017 format
# ─────────────────────────────────────────────
COLUMN_MAP = {
    "tot_fwd_pkts":       "Total Fwd Packets",
    "tot_bwd_pkts":       "Total Backward Packets",
    "totlen_fwd_pkts":    "Total Length of Fwd Packets",
    "totlen_bwd_pkts":    "Total Length of Bwd Packets",
    "fwd_pkt_len_max":    "Fwd Packet Length Max",
    "fwd_pkt_len_min":    "Fwd Packet Length Min",
    "fwd_pkt_len_mean":   "Fwd Packet Length Mean",
    "fwd_pkt_len_std":    "Fwd Packet Length Std",
    "bwd_pkt_len_max":    "Bwd Packet Length Max",
    "bwd_pkt_len_min":    "Bwd Packet Length Min",
    "bwd_pkt_len_mean":   "Bwd Packet Length Mean",
    "bwd_pkt_len_std":    "Bwd Packet Length Std",
    "pkt_len_max":        "Max Packet Length",
    "pkt_len_min":        "Min Packet Length",
    "pkt_len_mean":       "Packet Length Mean",
    "pkt_len_std":        "Packet Length Std",
    "pkt_len_var":        "Packet Length Variance",
    "fwd_header_len":     "Fwd Header Length",
    "bwd_header_len":     "Bwd Header Length",
    "fwd_seg_size_min":   "min_seg_size_forward",
    "fwd_act_data_pkts":  "act_data_pkt_fwd",
    "init_fwd_win_byts":  "Init_Win_bytes_forward",
    "init_bwd_win_byts":  "Init_Win_bytes_backward",
    "flow_iat_mean":      "Flow IAT Mean",
    "flow_iat_std":       "Flow IAT Std",
    "flow_iat_max":       "Flow IAT Max",
    "flow_iat_min":       "Flow IAT Min",
    "fwd_iat_tot":        "Fwd IAT Total",
    "fwd_iat_mean":       "Fwd IAT Mean",
    "fwd_iat_std":        "Fwd IAT Std",
    "fwd_iat_max":        "Fwd IAT Max",
    "fwd_iat_min":        "Fwd IAT Min",
    "bwd_iat_tot":        "Bwd IAT Total",
    "bwd_iat_mean":       "Bwd IAT Mean",
    "bwd_iat_std":        "Bwd IAT Std",
    "bwd_iat_max":        "Bwd IAT Max",
    "bwd_iat_min":        "Bwd IAT Min",
    "fwd_pkts_s":         "Fwd Packets/s",
    "bwd_pkts_s":         "Bwd Packets/s",
    "flow_byts_s":        "Flow Bytes/s",
    "flow_pkts_s":        "Flow Packets/s",
    "flow_duration":      "Flow Duration",
    "active_mean":        "Active Mean",
    "active_min":         "Active Min",
    "idle_mean":          "Idle Mean",
    "src_ip":             "src_ip",
    "dst_ip":             "dst_ip",
    "src_port":           "src_port",
    "dst_port":           "dst_port",
    "protocol":           "protocol",
    "timestamp":          "timestamp",
}


# ══════════════════════════════════════════════
# COLUMN RENAMING
# ══════════════════════════════════════════════
def rename_columns(df: pd.DataFrame) -> pd.DataFrame:
    return df.rename(columns=COLUMN_MAP)


# ══════════════════════════════════════════════
# COMPATIBILITY CHECK
# ══════════════════════════════════════════════
def check_compatibility(df: pd.DataFrame, selected_feats: list):
    matched = [f for f in selected_feats if f in df.columns]
    missing = [f for f in selected_feats if f not in df.columns]
    pct     = len(matched) / len(selected_feats) * 100
    status  = "✅ GOOD" if pct >= 80 else "⚠️  PARTIAL" if pct >= 60 else "❌ POOR"

    print("\n" + "=" * 52)
    print("  COLUMN COMPATIBILITY REPORT")
    print("=" * 52)
    print(f"  Model expects  : {len(selected_feats)} features")
    print(f"  Matched        : {len(matched)}/{len(selected_feats)}")
    print(f"  Missing (→ 0)  : {len(missing)}/{len(selected_feats)}")
    if missing:
        print(f"\n  Missing features (filled with 0):")
        for m in missing:
            print(f"    - {m}")
    print(f"\n  Compatibility  : {pct:.1f}%  {status}")
    print("=" * 52 + "\n")


# ══════════════════════════════════════════════
# INTERNAL: LOAD CSV → RENAMED DATAFRAME
# ══════════════════════════════════════════════
def _load_and_rename(csv_path: Path, selected_feats: list) -> pd.DataFrame:
    if not csv_path.exists() or csv_path.stat().st_size == 0:
        log.error(f"Output CSV is empty or missing: {csv_path}")
        return pd.DataFrame()

    df = pd.read_csv(csv_path, low_memory=False)
    log.info(f"  Flows extracted : {len(df)}")

    if df.empty:
        log.warning("No flows extracted from capture.")
        return pd.DataFrame()

    df_renamed = rename_columns(df)
    check_compatibility(df_renamed, selected_feats)
    return df_renamed


# ══════════════════════════════════════════════
# PUBLIC API — called by detect.py
# ══════════════════════════════════════════════
def run_live_capture(
    interface: str,
    duration: int,
    selected_feats: list,
) -> pd.DataFrame:
    """
    Captures live traffic using Scapy directly (cicflowmeter has a
    known packet-filtering bug on Windows that causes empty output).
    Aggregates packets into flows and computes CICFlowMeter-compatible
    features using the FlowRecord/FlowAggregator classes.
    """
    from scapy.all import sniff, IP, TCP, UDP  # type: ignore

    log.info(f"[LIVE CAPTURE] Interface : {interface}")
    log.info(f"[LIVE CAPTURE] Duration  : {duration}s")
    log.info(f"[LIVE CAPTURE] Engine    : Scapy (direct)")
    log.info("Capturing ... press Ctrl+C to stop early.\n")

    # ── Flow aggregation ──────────────────────
    flows:    dict[tuple, dict] = {}
    complete: list[dict]        = []
    FLOW_TIMEOUT = 120

    def flow_key(src_ip, dst_ip, src_port, dst_port, proto):
        fwd = (src_ip, dst_ip, src_port, dst_port, proto)
        bwd = (dst_ip, src_ip, dst_port, src_port, proto)
        return min(fwd, bwd)

    def process_packet(pkt):
        if IP not in pkt:
            return

        ts          = float(pkt.time)
        src_ip      = pkt[IP].src
        dst_ip      = pkt[IP].dst
        length      = len(pkt)
        proto       = pkt[IP].proto
        src_port    = dst_port = 0
        win_size    = None
        is_fin_rst  = False
        header_len  = len(pkt[IP])
        payload_len = 0

        if TCP in pkt:
            src_port    = pkt[TCP].sport
            dst_port    = pkt[TCP].dport
            win_size    = pkt[TCP].window
            flags       = int(pkt[TCP].flags)
            header_len  = pkt[TCP].dataofs * 4
            payload_len = len(pkt[TCP].payload)
            is_fin_rst  = bool(flags & 0x01) or bool(flags & 0x04)
        elif UDP in pkt:
            src_port    = pkt[UDP].sport
            dst_port    = pkt[UDP].dport
            header_len  = 8
            payload_len = len(pkt[UDP].payload)

        key    = flow_key(src_ip, dst_ip, src_port, dst_port, proto)
        is_fwd = (src_ip, src_port) <= (dst_ip, dst_port)

        if key not in flows:
            flows[key] = {
                "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": src_port, "dst_port": dst_port,
                "protocol": proto,
                "start_ts": ts, "last_ts": ts,
                "fwd_lens": [], "bwd_lens": [],
                "fwd_iats": [], "bwd_iats": [],
                "flow_iats": [],
                "fwd_header_lens": [], "bwd_header_lens": [],
                "fwd_win": None, "bwd_win": None,
                "fwd_act_data": 0, "min_seg_fwd": None,
                "active": [], "idle": [],
                "prev_ts": ts, "fwd_prev_ts": None, "bwd_prev_ts": None,
                "last_active": ts,
            }

        f   = flows[key]
        iat = ts - f["prev_ts"]
        f["flow_iats"].append(iat)
        f["prev_ts"] = ts
        f["last_ts"] = ts

        if iat > 1.0:
            f["idle"].append(iat)
            f["active"].append(ts - f["last_active"])
            f["last_active"] = ts

        if is_fwd:
            f["fwd_lens"].append(length)
            f["fwd_header_lens"].append(header_len)
            if f["fwd_prev_ts"] is not None:
                f["fwd_iats"].append(ts - f["fwd_prev_ts"])
            f["fwd_prev_ts"] = ts
            if payload_len > 0:
                f["fwd_act_data"] += 1
                f["min_seg_fwd"] = (payload_len if f["min_seg_fwd"] is None
                                    else min(f["min_seg_fwd"], payload_len))
            if win_size is not None and f["fwd_win"] is None:
                f["fwd_win"] = win_size
        else:
            f["bwd_lens"].append(length)
            f["bwd_header_lens"].append(header_len)
            if f["bwd_prev_ts"] is not None:
                f["bwd_iats"].append(ts - f["bwd_prev_ts"])
            f["bwd_prev_ts"] = ts
            if win_size is not None and f["bwd_win"] is None:
                f["bwd_win"] = win_size

        if is_fin_rst:
            complete.append(flows.pop(key))

        # Expire idle flows
        expired = [k for k, v in flows.items()
                   if ts - v["last_ts"] > FLOW_TIMEOUT]
        for k in expired:
            complete.append(flows.pop(k))

    # ── Capture ──────────────────────────────
    try:
        sniff(
            iface=interface,
            prn=process_packet,
            store=False,
            timeout=duration,
        )
    except KeyboardInterrupt:
        log.info("Capture stopped by user.")

    # Flush remaining flows
    complete.extend(flows.values())
    log.info(f"Capture complete  |  {len(complete)} flows collected")

    if not complete:
        log.warning("No flows captured — check interface and Admin rights.")
        return pd.DataFrame()

    # ── Convert flows to feature rows ────────
    def safe(arr, fn, default=0.0):
        return fn(arr) if arr else default

    def iat_stats(iats):
        if not iats:
            return 0.0, 0.0, 0.0, 0.0, 0.0
        a = np.array(iats) * 1e6
        return float(a.mean()), float(a.std()), float(a.max()), float(a.min()), float(a.sum())

    rows = []
    for f in complete:
        dur      = max(f["last_ts"] - f["start_ts"], 1e-9)
        all_lens = f["fwd_lens"] + f["bwd_lens"]
        n_fwd    = len(f["fwd_lens"])
        n_bwd    = len(f["bwd_lens"])

        fi_mean, fi_std, fi_max, fi_min, _ = iat_stats(f["flow_iats"])
        fw_mean, fw_std, fw_max, fw_min, fw_tot = iat_stats(f["fwd_iats"])
        bw_mean, bw_std, bw_max, bw_min, bw_tot = iat_stats(f["bwd_iats"])

        rows.append({
            # Metadata
            "src_ip":   f["src_ip"],   "dst_ip":   f["dst_ip"],
            "src_port": f["src_port"], "dst_port": f["dst_port"],
            "protocol": f["protocol"],
            # Counts
            "Total Fwd Packets":           n_fwd,
            "Total Backward Packets":      n_bwd,
            "Total Length of Fwd Packets": sum(f["fwd_lens"]),
            "Total Length of Bwd Packets": sum(f["bwd_lens"]),
            # Fwd lengths
            "Fwd Packet Length Max":  safe(f["fwd_lens"], max),
            "Fwd Packet Length Min":  safe(f["fwd_lens"], min),
            "Fwd Packet Length Mean": safe(f["fwd_lens"], np.mean),
            "Fwd Packet Length Std":  safe(f["fwd_lens"], np.std),
            # Bwd lengths
            "Bwd Packet Length Max":  safe(f["bwd_lens"], max),
            "Bwd Packet Length Min":  safe(f["bwd_lens"], min),
            "Bwd Packet Length Mean": safe(f["bwd_lens"], np.mean),
            "Bwd Packet Length Std":  safe(f["bwd_lens"], np.std),
            # Combined lengths
            "Packet Length Mean": safe(all_lens, np.mean),
            "Packet Length Std":  safe(all_lens, np.std),
            "Max Packet Length":  safe(all_lens, max),
            "Min Packet Length":  safe(all_lens, min),
            # Headers
            "Fwd Header Length": sum(f["fwd_header_lens"]),
            "Bwd Header Length": sum(f["bwd_header_lens"]),
            # IAT — flow
            "Flow IAT Mean": fi_mean, "Flow IAT Std": fi_std,
            "Flow IAT Max":  fi_max,  "Flow IAT Min": fi_min,
            # IAT — fwd
            "Fwd IAT Total": fw_tot,  "Fwd IAT Mean": fw_mean,
            "Fwd IAT Std":   fw_std,  "Fwd IAT Max":  fw_max,
            "Fwd IAT Min":   fw_min,
            # IAT — bwd
            "Bwd IAT Total": bw_tot,  "Bwd IAT Mean": bw_mean,
            "Bwd IAT Std":   bw_std,  "Bwd IAT Max":  bw_max,
            "Bwd IAT Min":   bw_min,
            # Rates
            "Fwd Packets/s": n_fwd / dur,
            "Bwd Packets/s": n_bwd / dur,
            # TCP
            "Init_Win_bytes_forward":  f["fwd_win"] if f["fwd_win"] is not None else 0,
            "Init_Win_bytes_backward": f["bwd_win"] if f["bwd_win"] is not None else 0,
            "act_data_pkt_fwd":        f["fwd_act_data"],
            "min_seg_size_forward":    f["min_seg_fwd"] if f["min_seg_fwd"] is not None else 0,
            # Active / idle
            "Active Mean": safe(f["active"], np.mean),
            "Active Min":  safe(f["active"], min),
            "Idle Mean":   safe(f["idle"],   np.mean),
        })

    df = pd.DataFrame(rows)

    # Save for reference
    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_csv = CAPTURE_DIR / f"live_{ts}.csv"
    df.to_csv(out_csv, index=False)
    log.info(f"Flows saved → {out_csv}")

    # Compatibility check
    check_compatibility(df, selected_feats)

    return df


def run_pcap_capture(
    pcap_path: str,
    selected_feats: list,
) -> pd.DataFrame:
    """
    Reads a saved PCAP file using Scapy directly (no tcpdump needed).
    Aggregates packets into flows and extracts features.
    """
    from scapy.all import PcapReader, IP, TCP, UDP  # type: ignore

    pcap = Path(pcap_path)
    if not pcap.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap}")

    log.info(f"[PCAP CAPTURE] File   : {pcap.name}")
    log.info(f"[PCAP CAPTURE] Engine : Scapy PcapReader (no tcpdump needed)")

    # ── Same flow aggregation as live mode ────
    flows:    dict[tuple, dict] = {}
    complete: list[dict]        = []
    FLOW_TIMEOUT = 120

    def flow_key(src_ip, dst_ip, src_port, dst_port, proto):
        fwd = (src_ip, dst_ip, src_port, dst_port, proto)
        bwd = (dst_ip, src_ip, dst_port, src_port, proto)
        return min(fwd, bwd)

    log.info("Reading packets from PCAP ...")
    pkt_count = 0

    with PcapReader(str(pcap)) as reader:
        for pkt in reader:
            if IP not in pkt:
                continue

            pkt_count += 1
            ts          = float(pkt.time)
            src_ip      = pkt[IP].src
            dst_ip      = pkt[IP].dst
            length      = len(pkt)
            proto       = pkt[IP].proto
            src_port    = dst_port = 0
            win_size    = None
            is_fin_rst  = False
            header_len  = len(pkt[IP])
            payload_len = 0

            if TCP in pkt:
                src_port    = pkt[TCP].sport
                dst_port    = pkt[TCP].dport
                win_size    = pkt[TCP].window
                flags       = int(pkt[TCP].flags)
                header_len  = pkt[TCP].dataofs * 4
                payload_len = len(pkt[TCP].payload)
                is_fin_rst  = bool(flags & 0x01) or bool(flags & 0x04)
            elif UDP in pkt:
                src_port    = pkt[UDP].sport
                dst_port    = pkt[UDP].dport
                header_len  = 8
                payload_len = len(pkt[UDP].payload)

            key    = flow_key(src_ip, dst_ip, src_port, dst_port, proto)
            is_fwd = (src_ip, src_port) <= (dst_ip, dst_port)

            if key not in flows:
                flows[key] = {
                    "src_ip": src_ip, "dst_ip": dst_ip,
                    "src_port": src_port, "dst_port": dst_port,
                    "protocol": proto,
                    "start_ts": ts, "last_ts": ts,
                    "fwd_lens": [], "bwd_lens": [],
                    "fwd_iats": [], "bwd_iats": [],
                    "flow_iats": [],
                    "fwd_header_lens": [], "bwd_header_lens": [],
                    "fwd_win": None, "bwd_win": None,
                    "fwd_act_data": 0, "min_seg_fwd": None,
                    "active": [], "idle": [],
                    "prev_ts": ts, "fwd_prev_ts": None,
                    "bwd_prev_ts": None, "last_active": ts,
                }

            f   = flows[key]
            iat = ts - f["prev_ts"]
            f["flow_iats"].append(iat)
            f["prev_ts"] = ts
            f["last_ts"] = ts

            if iat > 1.0:
                f["idle"].append(iat)
                f["active"].append(ts - f["last_active"])
                f["last_active"] = ts

            if is_fwd:
                f["fwd_lens"].append(length)
                f["fwd_header_lens"].append(header_len)
                if f["fwd_prev_ts"] is not None:
                    f["fwd_iats"].append(ts - f["fwd_prev_ts"])
                f["fwd_prev_ts"] = ts
                if payload_len > 0:
                    f["fwd_act_data"] += 1
                    f["min_seg_fwd"] = (payload_len if f["min_seg_fwd"] is None
                                        else min(f["min_seg_fwd"], payload_len))
                if win_size is not None and f["fwd_win"] is None:
                    f["fwd_win"] = win_size
            else:
                f["bwd_lens"].append(length)
                f["bwd_header_lens"].append(header_len)
                if f["bwd_prev_ts"] is not None:
                    f["bwd_iats"].append(ts - f["bwd_prev_ts"])
                f["bwd_prev_ts"] = ts
                if win_size is not None and f["bwd_win"] is None:
                    f["bwd_win"] = win_size

            if is_fin_rst:
                complete.append(flows.pop(key))

            # Expire idle flows periodically
            if pkt_count % 10000 == 0:
                expired = [k for k, v in flows.items()
                           if ts - v["last_ts"] > FLOW_TIMEOUT]
                for k in expired:
                    complete.append(flows.pop(k))
                log.info(f"  Packets processed: {pkt_count:,}  |  Flows: {len(complete)}")

    # Flush remaining
    complete.extend(flows.values())
    log.info(f"PCAP read complete  |  {pkt_count:,} packets  |  {len(complete)} flows")

    if not complete:
        log.warning("No flows extracted from PCAP.")
        return pd.DataFrame()

    # ── Convert to feature DataFrame (same as live mode) ──
    def safe(arr, fn, default=0.0):
        return fn(arr) if arr else default

    def iat_stats(iats):
        if not iats:
            return 0.0, 0.0, 0.0, 0.0, 0.0
        a = np.array(iats) * 1e6
        return float(a.mean()), float(a.std()), float(a.max()), float(a.min()), float(a.sum())

    rows = []
    for f in complete:
        dur      = max(f["last_ts"] - f["start_ts"], 1e-9)
        all_lens = f["fwd_lens"] + f["bwd_lens"]
        n_fwd    = len(f["fwd_lens"])
        n_bwd    = len(f["bwd_lens"])

        fi_mean, fi_std, fi_max, fi_min, _       = iat_stats(f["flow_iats"])
        fw_mean, fw_std, fw_max, fw_min, fw_tot  = iat_stats(f["fwd_iats"])
        bw_mean, bw_std, bw_max, bw_min, bw_tot  = iat_stats(f["bwd_iats"])

        rows.append({
            "src_ip":   f["src_ip"],   "dst_ip":   f["dst_ip"],
            "src_port": f["src_port"], "dst_port": f["dst_port"],
            "protocol": f["protocol"],
            "Total Fwd Packets":           n_fwd,
            "Total Backward Packets":      n_bwd,
            "Total Length of Fwd Packets": sum(f["fwd_lens"]),
            "Total Length of Bwd Packets": sum(f["bwd_lens"]),
            "Fwd Packet Length Max":  safe(f["fwd_lens"], max),
            "Fwd Packet Length Min":  safe(f["fwd_lens"], min),
            "Fwd Packet Length Mean": safe(f["fwd_lens"], np.mean),
            "Fwd Packet Length Std":  safe(f["fwd_lens"], np.std),
            "Bwd Packet Length Max":  safe(f["bwd_lens"], max),
            "Bwd Packet Length Min":  safe(f["bwd_lens"], min),
            "Bwd Packet Length Mean": safe(f["bwd_lens"], np.mean),
            "Bwd Packet Length Std":  safe(f["bwd_lens"], np.std),
            "Packet Length Mean": safe(all_lens, np.mean),
            "Packet Length Std":  safe(all_lens, np.std),
            "Max Packet Length":  safe(all_lens, max),
            "Min Packet Length":  safe(all_lens, min),
            "Fwd Header Length": sum(f["fwd_header_lens"]),
            "Bwd Header Length": sum(f["bwd_header_lens"]),
            "Flow IAT Mean": fi_mean, "Flow IAT Std": fi_std,
            "Flow IAT Max":  fi_max,  "Flow IAT Min": fi_min,
            "Fwd IAT Total": fw_tot,  "Fwd IAT Mean": fw_mean,
            "Fwd IAT Std":   fw_std,  "Fwd IAT Max":  fw_max,
            "Fwd IAT Min":   fw_min,
            "Bwd IAT Total": bw_tot,  "Bwd IAT Mean": bw_mean,
            "Bwd IAT Std":   bw_std,  "Bwd IAT Max":  bw_max,
            "Bwd IAT Min":   bw_min,
            "Fwd Packets/s": n_fwd / dur,
            "Bwd Packets/s": n_bwd / dur,
            "Init_Win_bytes_forward":  f["fwd_win"] if f["fwd_win"] is not None else 0,
            "Init_Win_bytes_backward": f["bwd_win"] if f["bwd_win"] is not None else 0,
            "act_data_pkt_fwd":        f["fwd_act_data"],
            "min_seg_size_forward":    f["min_seg_fwd"] if f["min_seg_fwd"] is not None else 0,
            "Active Mean": safe(f["active"], np.mean),
            "Active Min":  safe(f["active"], min),
            "Idle Mean":   safe(f["idle"],   np.mean),
        })

    df = pd.DataFrame(rows)

    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_csv = CAPTURE_DIR / f"pcap_{ts}.csv"
    df.to_csv(out_csv, index=False)
    log.info(f"Flows saved → {out_csv}")

    check_compatibility(df, selected_feats)
    return df


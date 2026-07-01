"""
visualize.py — AI-IDS Evaluation Visualizer
Generates all evaluation charts from saved logs/artifacts.

Usage:
  Standalone : python src/visualize/visualize.py
  Auto-called: from detect.py --mode test after evaluation

Output: logs/plots/*.png  (all charts saved + displayed)
"""

import json
import warnings
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
import pandas as pd
import seaborn as sns


from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
    roc_curve,
)

warnings.filterwarnings("ignore")

# ─────────────────────────────────────────────
# PATHS
# ─────────────────────────────────────────────
ROOT_DIR        = Path(__file__).resolve().parents[2]
LOGS_DIR        = ROOT_DIR / "logs"
PLOTS_DIR       = LOGS_DIR / "plots"
PLOTS_DIR.mkdir(parents=True, exist_ok=True)

DETECTIONS_LOG  = LOGS_DIR / "detections.jsonl"
CV_RESULTS      = ROOT_DIR / "models" / "cv_results.json"
FEATURES_PATH   = ROOT_DIR / "models" / "feature_names.pkl"
PREPROC_PATH    = ROOT_DIR / "models" / "preprocess_info.pkl"
TEST_SPLIT_PATH = ROOT_DIR / "data" / "processed" / "test_split.csv"
LABELS_PATH     = ROOT_DIR / "config" / "labels.json"

# ─────────────────────────────────────────────
# STYLE
# ─────────────────────────────────────────────
PALETTE = {
    "bg":        "#0f1117",
    "surface":   "#1a1d27",
    "border":    "#2e3250",
    "accent":    "#4f8ef7",
    "green":     "#3dd68c",
    "red":       "#f76f6f",
    "yellow":    "#f7c948",
    "purple":    "#a78bfa",
    "text":      "#e2e8f0",
    "subtext":   "#8892a4",
}

SEVERITY_COLORS = {
    "BENIGN":    PALETTE["green"],
    "MEDIUM":    PALETTE["yellow"],
    "HIGH":      "#f7934f",
    "CRITICAL":  PALETTE["red"],
}

def apply_style():
    plt.rcParams.update({
        "figure.facecolor":  PALETTE["bg"],
        "axes.facecolor":    PALETTE["surface"],
        "axes.edgecolor":    PALETTE["border"],
        "axes.labelcolor":   PALETTE["text"],
        "axes.titlecolor":   PALETTE["text"],
        "axes.titlesize":    13,
        "axes.labelsize":    11,
        "xtick.color":       PALETTE["subtext"],
        "ytick.color":       PALETTE["subtext"],
        "xtick.labelsize":   9,
        "ytick.labelsize":   9,
        "grid.color":        PALETTE["border"],
        "grid.linewidth":    0.6,
        "text.color":        PALETTE["text"],
        "legend.facecolor":  PALETTE["surface"],
        "legend.edgecolor":  PALETTE["border"],
        "legend.fontsize":   9,
        "figure.titlesize":  15,
        "figure.titleweight": "bold",
    })

def save_and_show(fig, filename: str, title: str):
    path = PLOTS_DIR / filename
    fig.savefig(path, dpi=150, bbox_inches="tight",
                facecolor=PALETTE["bg"])
    print(f"  ✅ Saved → {path}")
    plt.show(block=False)
    plt.pause(0.1)


# ─────────────────────────────────────────────
# DATA LOADERS
# ─────────────────────────────────────────────
def load_label_map():
    with open(LABELS_PATH) as f:
        return json.load(f)

def label_name(lid, label_map):
    return label_map.get(str(int(lid)), f"Class {lid}")

def load_detections():
    records = []
    with open(DETECTIONS_LOG) as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    df = pd.DataFrame(records)
    return df[df["mode"] == "file"].reset_index(drop=True)

def load_ground_truth_and_preds(label_map):
    det_df  = load_detections()
    gt_df   = pd.read_csv(TEST_SPLIT_PATH, low_memory=False)
    gt_df.columns = gt_df.columns.str.strip()

    n       = min(len(det_df), len(gt_df))
    y_true  = gt_df["Label"].astype(int).iloc[:n].values
    y_pred  = det_df["label_id"].astype(int).iloc[:n].values
    confs   = det_df["confidence"].iloc[:n].values

    return y_true, y_pred, confs


# ══════════════════════════════════════════════
# 1. CONFUSION MATRIX HEATMAP
# ══════════════════════════════════════════════
def plot_confusion_matrix(y_true, y_pred, label_map):
    apply_style()
    print("\n[1/9] Confusion Matrix Heatmap ...")

    labels      = sorted(set(y_true.tolist() + y_pred.tolist()))
    names       = [label_name(l, label_map) for l in labels]
    short_names = [n.replace("Rare Attack (XSS / SQLi / Command Injection)", "Rare Attack")
                    .replace("Web Attack - Brute Force", "Web BruteForce")
                    .replace("DoS ", "DoS-")
                   for n in names]

    cm     = confusion_matrix(y_true, y_pred, labels=labels)
    cm_pct = cm.astype(float) / cm.sum(axis=1, keepdims=True).clip(min=1) * 100

    fig, ax = plt.subplots(figsize=(14, 11))
    fig.suptitle("Confusion Matrix — AI-IDS Detection", y=1.01)

    sns.heatmap(
        cm_pct,
        annot=True,
        fmt=".1f",
        cmap=sns.color_palette("Blues", as_cmap=True),
        xticklabels=short_names,
        yticklabels=short_names,
        linewidths=0.5,
        linecolor=PALETTE["border"],
        ax=ax,
        cbar_kws={"label": "% of True Class"},
        annot_kws={"size": 8},
    )

    ax.set_xlabel("Predicted Label", labelpad=12)
    ax.set_ylabel("True Label",      labelpad=12)
    ax.set_title("Row-normalised (% of each true class predicted as each label)")
    plt.xticks(rotation=45, ha="right")
    plt.yticks(rotation=0)
    plt.tight_layout()

    save_and_show(fig, "1_confusion_matrix.png", "Confusion Matrix")


# ══════════════════════════════════════════════
# 2. PER-CLASS F1 BAR CHART
# ══════════════════════════════════════════════
def plot_per_class_f1(y_true, y_pred, label_map):
    apply_style()
    print("[2/9] Per-Class F1 Bar Chart ...")

    labels = sorted(set(y_true.tolist()))
    names  = [label_name(l, label_map) for l in labels]
    report = classification_report(
        y_true, y_pred, labels=labels,
        target_names=names, output_dict=True, zero_division=0
    )

    f1_scores  = [report[n]["f1-score"]  for n in names]
    precisions = [report[n]["precision"] for n in names]
    recalls    = [report[n]["recall"]    for n in names]

    x   = np.arange(len(names))
    w   = 0.25
    fig, ax = plt.subplots(figsize=(15, 7))
    fig.suptitle("Per-Class Precision / Recall / F1 — AI-IDS")

    bars_f1  = ax.bar(x - w,   f1_scores,  w, label="F1",        color=PALETTE["accent"],  alpha=0.9)
    bars_pre = ax.bar(x,        precisions, w, label="Precision", color=PALETTE["green"],   alpha=0.9)
    bars_rec = ax.bar(x + w,    recalls,    w, label="Recall",    color=PALETTE["yellow"],  alpha=0.9)

    # Threshold line
    ax.axhline(0.8, color=PALETTE["red"], linestyle="--", linewidth=1.2,
               label="0.80 threshold")

    # Value labels on F1 bars
    for bar, val in zip(bars_f1, f1_scores):
        if val > 0.05:
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                    f"{val:.2f}", ha="center", va="bottom",
                    fontsize=7, color=PALETTE["text"])

    short = [n.replace("Rare Attack (XSS / SQLi / Command Injection)", "Rare Atk")
              .replace("Web Attack - Brute Force", "Web BF")
              .replace("DoS ", "DoS-")
             for n in names]

    ax.set_xticks(x)
    ax.set_xticklabels(short, rotation=40, ha="right", fontsize=8)
    ax.set_ylabel("Score")
    ax.set_ylim(0, 1.12)
    ax.set_title("Blue=F1  |  Green=Precision  |  Yellow=Recall")
    ax.legend(loc="lower right")
    ax.yaxis.grid(True, alpha=0.4)
    ax.set_axisbelow(True)
    plt.tight_layout()

    save_and_show(fig, "2_per_class_f1.png", "Per-Class F1")


# ══════════════════════════════════════════════
# 3. DETECTION RATE PER ATTACK TYPE
# ══════════════════════════════════════════════
def plot_detection_rate(y_true, y_pred, label_map):
    apply_style()
    print("[3/9] Detection Rate Per Attack Type ...")

    attack_labels = sorted([l for l in set(y_true) if l != 0])
    names, rates, totals, detected_counts = [], [], [], []

    for lid in attack_labels:
        mask      = y_true == lid
        total_c   = mask.sum()
        detected  = int(((y_true == lid) & (y_pred == lid)).sum())
        rate      = detected / total_c * 100 if total_c > 0 else 0
        names.append(label_name(lid, label_map)
                     .replace("Rare Attack (XSS / SQLi / Command Injection)", "Rare Atk")
                     .replace("Web Attack - Brute Force", "Web BruteForce")
                     .replace("DoS ", "DoS-"))
        rates.append(rate)
        totals.append(total_c)
        detected_counts.append(detected)

    colors = [PALETTE["green"] if r >= 90
              else PALETTE["yellow"] if r >= 70
              else PALETTE["red"]
              for r in rates]

    fig, ax = plt.subplots(figsize=(14, 7))
    fig.suptitle("Detection Rate Per Attack Type — AI-IDS")

    bars = ax.barh(names, rates, color=colors, alpha=0.88, edgecolor=PALETTE["border"])

    # Labels
    for bar, rate, det, tot in zip(bars, rates, detected_counts, totals):
        ax.text(min(rate + 1, 101), bar.get_y() + bar.get_height()/2,
                f"{rate:.1f}%  ({det}/{tot})",
                va="center", fontsize=8, color=PALETTE["text"])

    ax.axvline(80,  color=PALETTE["yellow"], linestyle="--", linewidth=1, alpha=0.7, label="80% threshold")
    ax.axvline(90,  color=PALETTE["green"],  linestyle="--", linewidth=1, alpha=0.7, label="90% threshold")
    ax.axvline(100, color=PALETTE["border"], linestyle="-",  linewidth=0.8)

    legend_patches = [
        mpatches.Patch(color=PALETTE["green"],  label="≥ 90% — Strong"),
        mpatches.Patch(color=PALETTE["yellow"], label="70–90% — Moderate"),
        mpatches.Patch(color=PALETTE["red"],    label="< 70% — Weak"),
    ]
    ax.legend(handles=legend_patches, loc="lower right")

    ax.set_xlim(0, 115)
    ax.set_xlabel("Detection Rate (%)")
    ax.set_title("Green ≥ 90%  |  Yellow 70–90%  |  Red < 70%")
    ax.xaxis.grid(True, alpha=0.3)
    ax.set_axisbelow(True)
    plt.tight_layout()

    save_and_show(fig, "3_detection_rate.png", "Detection Rate")


# ══════════════════════════════════════════════
# 4. CROSS-VALIDATION FOLD PERFORMANCE
# ══════════════════════════════════════════════
def plot_cv_results():
    apply_style()
    print("[4/9] Cross-Validation Fold Performance ...")

    if not CV_RESULTS.exists():
        print("  ⚠️  cv_results.json not found — skipping CV chart.")
        print("      Re-run train_model.py to generate it.")
        return

    with open(CV_RESULTS) as f:
        cv = json.load(f)

    folds       = list(range(1, cv["n_folds"] + 1))
    metrics     = {
        "Accuracy":          cv["per_fold"]["accuracy"],
        "Balanced Accuracy": cv["per_fold"]["balanced_accuracy"],
        "Macro F1":          cv["per_fold"]["macro_f1"],
        "Weighted F1":       cv["per_fold"]["weighted_f1"],
    }
    colors_map  = {
        "Accuracy":          PALETTE["accent"],
        "Balanced Accuracy": PALETTE["yellow"],
        "Macro F1":          PALETTE["green"],
        "Weighted F1":       PALETTE["purple"],
    }

    fig, axes = plt.subplots(1, 2, figsize=(16, 6))
    fig.suptitle("Cross-Validation Performance (5-Fold Stratified) — AI-IDS")

    # Left — line chart per fold
    ax = axes[0]
    for metric, vals in metrics.items():
        ax.plot(folds, vals, marker="o", linewidth=2,
                color=colors_map[metric], label=metric, markersize=6)
        # mean line
        ax.axhline(np.mean(vals), color=colors_map[metric],
                   linestyle="--", linewidth=0.8, alpha=0.5)

    ax.set_xlabel("Fold")
    ax.set_ylabel("Score")
    ax.set_title("Per-Fold Scores")
    ax.set_xticks(folds)
    ax.set_ylim(0, 1.05)
    ax.legend(loc="lower right")
    ax.yaxis.grid(True, alpha=0.4)
    ax.set_axisbelow(True)

    # Right — mean ± std bar chart
    ax2    = axes[1]
    labels = list(metrics.keys())
    means  = [np.mean(v) for v in metrics.values()]
    stds   = [np.std(v)  for v in metrics.values()]
    colors = [colors_map[l] for l in labels]
    x      = np.arange(len(labels))

    bars = ax2.bar(x, means, yerr=stds, capsize=6,
                   color=colors, alpha=0.85,
                   error_kw={"ecolor": PALETTE["text"], "elinewidth": 1.5})

    for bar, mean, std in zip(bars, means, stds):
        ax2.text(bar.get_x() + bar.get_width()/2,
                 bar.get_height() + std + 0.005,
                 f"{mean:.4f}\n±{std:.4f}",
                 ha="center", va="bottom", fontsize=8,
                 color=PALETTE["text"])

    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, rotation=15, ha="right")
    ax2.set_ylabel("Score")
    ax2.set_ylim(0, 1.15)
    ax2.set_title("Mean ± Std Across Folds")
    ax2.yaxis.grid(True, alpha=0.4)
    ax2.set_axisbelow(True)

    plt.tight_layout()
    save_and_show(fig, "4_cv_performance.png", "CV Performance")


# ══════════════════════════════════════════════
# 5. CONFIDENCE DISTRIBUTION HISTOGRAM
# ══════════════════════════════════════════════
def plot_confidence_distribution(confs, y_pred):
    apply_style()
    print("[5/9] Confidence Distribution Histogram ...")

    benign_confs = confs[y_pred == 0]
    attack_confs = confs[y_pred != 0]

    fig, axes = plt.subplots(1, 2, figsize=(16, 6))
    fig.suptitle("Model Confidence Distribution — AI-IDS")

    bins = np.linspace(0, 1, 41)

    # Left — all flows split by benign/attack
    ax = axes[0]
    ax.hist(benign_confs, bins=bins, color=PALETTE["green"],
            alpha=0.7, label=f"Benign  (n={len(benign_confs):,})", density=True)
    ax.hist(attack_confs, bins=bins, color=PALETTE["red"],
            alpha=0.7, label=f"Alert   (n={len(attack_confs):,})", density=True)
    ax.axvline(0.5, color=PALETTE["yellow"], linestyle="--",
               linewidth=1.2, label="50% threshold")
    ax.set_xlabel("Confidence Score")
    ax.set_ylabel("Density")
    ax.set_title("Benign vs Alert Confidence")
    ax.legend()
    ax.xaxis.grid(True, alpha=0.3)
    ax.set_axisbelow(True)

    # Right — cumulative distribution
    ax2 = axes[1]
    for label, arr, color in [
        ("Benign",  benign_confs, PALETTE["green"]),
        ("Alerts",  attack_confs, PALETTE["red"]),
        ("All",     confs,        PALETTE["accent"]),
    ]:
        sorted_c = np.sort(arr)
        cdf      = np.arange(1, len(sorted_c)+1) / len(sorted_c)
        ax2.plot(sorted_c, cdf, color=color, linewidth=2, label=label)

    ax2.axvline(0.9, color=PALETTE["yellow"], linestyle="--",
                linewidth=1, alpha=0.8, label="90% confidence")
    ax2.set_xlabel("Confidence Score")
    ax2.set_ylabel("Cumulative Proportion")
    ax2.set_title("Cumulative Distribution")
    ax2.legend()
    ax2.xaxis.grid(True, alpha=0.3)
    ax2.yaxis.grid(True, alpha=0.3)
    ax2.set_axisbelow(True)

    plt.tight_layout()
    save_and_show(fig, "5_confidence_distribution.png", "Confidence Distribution")


# ══════════════════════════════════════════════
# 6. CLASS DISTRIBUTION PLOT
# ══════════════════════════════════════════════
def plot_class_distribution(y_true, label_map):
    apply_style()
    print("[6/9] Class Distribution Plot ...")

    counts = pd.Series(y_true).value_counts().sort_index()
    names  = [label_name(l, label_map)
              .replace("Rare Attack (XSS / SQLi / Command Injection)", "Rare Atk")
              .replace("Web Attack - Brute Force", "Web BF")
              .replace("DoS ", "DoS-")
              for l in counts.index]

    colors = [PALETTE["green"] if l == 0 else PALETTE["red"]
              for l in counts.index]

    fig, axes = plt.subplots(1, 2, figsize=(16, 6))
    fig.suptitle("Test Set Class Distribution — AI-IDS")

    # Left — bar chart (log scale)
    ax = axes[0]
    bars = ax.bar(names, counts.values, color=colors, alpha=0.85,
                  edgecolor=PALETTE["border"])
    for bar, val in zip(bars, counts.values):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() * 1.05,
                f"{val:,}", ha="center", va="bottom",
                fontsize=7, color=PALETTE["text"])
    ax.set_yscale("log")
    ax.set_ylabel("Count (log scale)")
    ax.set_title("Sample Count Per Class (log scale)")
    plt.setp(ax.get_xticklabels(), rotation=40, ha="right", fontsize=8)
    ax.yaxis.grid(True, alpha=0.3)
    ax.set_axisbelow(True)

    # Right — pie chart (top 6 + other)
    ax2 = axes[1]
    top_n    = 6
    top_vals = counts.nlargest(top_n)
    other    = counts.iloc[top_n:].sum()
    pie_vals = list(top_vals.values) + ([other] if other > 0 else [])
    pie_lbls = [label_name(l, label_map)
                .replace("Rare Attack (XSS / SQLi / Command Injection)", "Rare Atk")
                .replace("Web Attack - Brute Force", "Web BF")
                .replace("DoS ", "DoS-")
                for l in top_vals.index] + (["Other attacks"] if other > 0 else [])

    pie_colors = [
        PALETTE["green"], PALETTE["accent"], PALETTE["yellow"],
        PALETTE["purple"], PALETTE["red"], "#f7934f", PALETTE["subtext"],
    ][:len(pie_vals)]

    wedges, texts, autotexts = ax2.pie(
        pie_vals, labels=pie_lbls, colors=pie_colors,
        autopct="%1.1f%%", startangle=140,
        wedgeprops={"edgecolor": PALETTE["bg"], "linewidth": 1.5},
        textprops={"color": PALETTE["text"], "fontsize": 8},
    )
    for at in autotexts:
        at.set_fontsize(7)
    ax2.set_title(f"Top {top_n} Classes by Volume")

    plt.tight_layout()
    save_and_show(fig, "6_class_distribution.png", "Class Distribution")


# ══════════════════════════════════════════════
# 7. ROC-AUC CURVE
# ══════════════════════════════════════════════
def plot_roc_curve(y_true, model_path=None):
    apply_style()
    print("[7/9] ROC-AUC Curve ...")

    try:
        import joblib as jl
        model          = jl.load(ROOT_DIR / "models" / "ids_model.pkl")
        selected_feats = jl.load(ROOT_DIR / "models" / "feature_names.pkl")
        preproc        = jl.load(ROOT_DIR / "models" / "preprocess_info.pkl")

        # Load raw test split and preprocess
        gt_df = pd.read_csv(TEST_SPLIT_PATH, low_memory=False)
        gt_df.columns = gt_df.columns.str.strip()

         # Inline preprocessing
        LEAKAGE = [
            "Destination Port", "Flow Duration",
            "Flow Bytes/s", "Flow Packets/s", "Packet Length Variance",
        ]
        X_test = gt_df.drop(columns=["Label"] + LEAKAGE, errors="ignore")

        skewed = preproc.get("skewed_cols_transformed", [])
        for col in skewed:
            if col in X_test.columns and (X_test[col] >= 0).all():
                X_test[col] = np.log1p(X_test[col])

        for col in selected_feats:
            if col not in X_test.columns:
                X_test[col] = 0.0
        X_test = X_test[selected_feats].fillna(0)

        from sklearn.preprocessing import LabelBinarizer
        y_proba = model.predict_proba(X_test)
        classes = model.classes_

        lb    = LabelBinarizer()
        y_bin = lb.fit_transform(y_true[:len(X_test)])

        fig, ax = plt.subplots(figsize=(10, 8))
        fig.suptitle("ROC Curves Per Class (OvR) — AI-IDS")

        colors_cycle = [
            PALETTE["accent"], PALETTE["green"], PALETTE["yellow"],
            PALETTE["purple"], PALETTE["red"], "#f7934f",
            "#06b6d4", "#ec4899", "#84cc16", "#f97316",
            "#a78bfa", "#34d399", "#fb923c",
        ]

        with open(LABELS_PATH) as f:
            label_map = json.load(f)

        for i, cls in enumerate(classes):
            if i >= y_bin.shape[1]:
                continue
            fpr, tpr, _ = roc_curve(y_bin[:, i], y_proba[:, i])
            auc_val      = roc_auc_score(y_bin[:, i], y_proba[:, i])
            name         = label_name(cls, label_map) \
                           .replace("Rare Attack (XSS / SQLi / Command Injection)", "Rare Atk") \
                           .replace("Web Attack - Brute Force", "Web BF") \
                           .replace("DoS ", "DoS-")
            ax.plot(fpr, tpr,
                    color=colors_cycle[i % len(colors_cycle)],
                    linewidth=1.6,
                    label=f"{name}  (AUC={auc_val:.3f})")

        ax.plot([0, 1], [0, 1], "k--", linewidth=1, alpha=0.5, label="Random")
        ax.set_xlabel("False Positive Rate")
        ax.set_ylabel("True Positive Rate")
        ax.set_title("One-vs-Rest ROC Curve Per Class")
        ax.legend(loc="lower right", fontsize=7)
        ax.xaxis.grid(True, alpha=0.3)
        ax.yaxis.grid(True, alpha=0.3)
        ax.set_axisbelow(True)
        plt.tight_layout()
        save_and_show(fig, "7_roc_auc.png", "ROC-AUC")

    except Exception as e:
        print(f"  ⚠️  ROC curve skipped: {e}")


# ══════════════════════════════════════════════
# 8. FEATURE IMPORTANCE PLOT
# ══════════════════════════════════════════════
def plot_feature_importance():
    apply_style()
    print("[8/9] Feature Importance Plot ...")

    try:
        import joblib as jl
        model  = jl.load(ROOT_DIR / "models" / "ids_model.pkl")
        feats  = jl.load(ROOT_DIR / "models" / "feature_names.pkl")

        importances = pd.Series(
            model.feature_importances_, index=feats
        ).sort_values(ascending=True)

        colors = [
            PALETTE["accent"] if v >= importances.quantile(0.75)
            else PALETTE["purple"] if v >= importances.quantile(0.50)
            else PALETTE["subtext"]
            for v in importances.values
        ]

        fig, ax = plt.subplots(figsize=(12, 10))
        fig.suptitle("Top Feature Importances — Random Forest AI-IDS")

        bars = ax.barh(importances.index, importances.values,
                       color=colors, alpha=0.88,
                       edgecolor=PALETTE["border"])

        for bar, val in zip(bars, importances.values):
            ax.text(val + 0.0003, bar.get_y() + bar.get_height()/2,
                    f"{val:.4f}", va="center", fontsize=7.5,
                    color=PALETTE["text"])

        legend_patches = [
            mpatches.Patch(color=PALETTE["accent"],  label="Top 25%"),
            mpatches.Patch(color=PALETTE["purple"],  label="Top 50%"),
            mpatches.Patch(color=PALETTE["subtext"], label="Bottom 50%"),
        ]
        ax.legend(handles=legend_patches, loc="lower right")

        ax.set_xlabel("Gini Importance")
        ax.set_title(f"All {len(feats)} Selected Features Ranked by Importance")
        ax.xaxis.grid(True, alpha=0.3)
        ax.set_axisbelow(True)
        plt.tight_layout()
        save_and_show(fig, "8_feature_importance.png", "Feature Importance")

    except Exception as e:
        print(f"  ⚠️  Feature importance skipped: {e}")


# ══════════════════════════════════════════════
# 9. RUNTIME / LATENCY CHART
# ══════════════════════════════════════════════
def plot_runtime(runtime_dict: dict | None = None):
    apply_style()
    print("[9/9] Runtime / Latency Chart ...")

    # Accept direct dict (from detect.py) or load from log
    if runtime_dict is None:
        runtime_log = LOGS_DIR / "detection_runtime.json"
        if not runtime_log.exists():
            print("  ⚠️  detection_runtime.json not found — skipping.")
            return
        with open(runtime_log) as f:
            data = json.load(f)
        rt = data.get("metrics", {})
    else:
        rt = runtime_dict

    stage_labels = ["File Read", "Preprocessing", "Model Inference"]
    stage_keys   = ["file_read_duration_s", "preprocessing_duration_s", "inference_duration_s"]
    stage_vals   = [rt.get(k, 0) for k in stage_keys]
    stage_colors = [PALETTE["purple"], PALETTE["yellow"], PALETTE["accent"]]

    total        = rt.get("total_duration_s",   sum(stage_vals))
    fps          = rt.get("flows_per_second",   0)
    avg_ms       = rt.get("avg_ms_per_flow",    0)
    n_flows      = rt.get("flows_classified",   0)

    fig, axes = plt.subplots(1, 2, figsize=(15, 6))
    fig.suptitle("Runtime & Latency Breakdown — AI-IDS Detection")

    # Left — stacked horizontal bar
    ax = axes[0]
    left = 0
    for label, val, color in zip(stage_labels, stage_vals, stage_colors):
        ax.barh(["Detection Pipeline"], val, left=left,
                color=color, alpha=0.88, label=f"{label}  ({val:.2f}s)",
                edgecolor=PALETTE["border"])
        ax.text(left + val/2, 0,
                f"{val:.1f}s\n({val/total*100:.0f}%)" if val > 0.5 else "",
                ha="center", va="center",
                fontsize=9, color=PALETTE["bg"], fontweight="bold")
        left += val

    ax.set_xlim(0, total * 1.1)
    ax.set_xlabel("Duration (seconds)")
    ax.set_title(f"Pipeline Stage Breakdown  (Total: {total:.1f}s)")
    ax.legend(loc="lower right", fontsize=8)
    ax.yaxis.grid(False)
    ax.xaxis.grid(True, alpha=0.3)
    ax.set_axisbelow(True)

    # Right — KPI cards
    ax2 = axes[1]
    ax2.axis("off")

    kpis = [
        ("Total Duration",    f"{total:.2f} s"),
        ("Flows Classified",  f"{n_flows:,}"),
        ("Throughput",        f"{fps:,.0f} flows/s"),
        ("Avg per Flow",      f"{avg_ms:.4f} ms"),
        ("Inference Only",    f"{rt.get('inference_duration_s', 0):.2f} s"),
    ]

    for i, (label, value) in enumerate(kpis):
        y_pos = 0.85 - i * 0.17
        ax2.add_patch(mpatches.FancyBboxPatch(
            (0.05, y_pos - 0.06), 0.9, 0.13,
            boxstyle="round,pad=0.02",
            facecolor=PALETTE["surface"],
            edgecolor=PALETTE["border"],
            transform=ax2.transAxes,
        ))
        ax2.text(0.15, y_pos + 0.005, label,
                 transform=ax2.transAxes,
                 fontsize=9, color=PALETTE["subtext"], va="center")
        ax2.text(0.85, y_pos + 0.005, value,
                 transform=ax2.transAxes,
                 fontsize=11, color=PALETTE["accent"],
                 va="center", ha="right", fontweight="bold")

    ax2.set_title("Performance KPIs", pad=10)
    plt.tight_layout()
    save_and_show(fig, "9_runtime_latency.png", "Runtime Latency")


# ══════════════════════════════════════════════
# MAIN ENTRY — generates all charts
# ══════════════════════════════════════════════
def generate_all_plots(
    y_true=None,
    y_pred=None,
    confs=None,
    runtime_dict=None,
):
    """
    Can be called with pre-computed arrays (from detect.py)
    or standalone (loads everything from saved files).
    """
    print("\n" + "=" * 62)
    print("  AI-IDS — GENERATING EVALUATION VISUALIZATIONS")
    print(f"  Output directory: {PLOTS_DIR}")
    print("=" * 62)

    label_map = load_label_map()

    # Load data if not passed in
    if y_true is None or y_pred is None or confs is None:
        print("\n  Loading detections and ground truth from saved files ...")
        y_true, y_pred, confs = load_ground_truth_and_preds(label_map)

    print(f"\n  Loaded {len(y_true):,} flows for visualization.\n")

    # ── Generate all charts ───────────────────
    plot_confusion_matrix(y_true, y_pred, label_map)
    plot_per_class_f1(y_true, y_pred, label_map)
    plot_detection_rate(y_true, y_pred, label_map)
    plot_cv_results()
    plot_confidence_distribution(confs, y_pred)
    plot_class_distribution(y_true, label_map)
    plot_roc_curve(y_true)
    plot_feature_importance()
    plot_runtime(runtime_dict)

    print("\n" + "=" * 62)
    print(f"  ✅ All plots saved → {PLOTS_DIR}")
    print("=" * 62 + "\n")

    plt.show() 


# ══════════════════════════════════════════════
# STANDALONE ENTRY POINT
# ══════════════════════════════════════════════
if __name__ == "__main__":
    generate_all_plots()
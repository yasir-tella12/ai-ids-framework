import numpy as np
import pandas as pd
import joblib
import time
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
    balanced_accuracy_score,
    accuracy_score,
    f1_score,
)
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import StandardScaler

# =============================
# CONFIG
# =============================
DATA_PATH = Path("data/processed/cicids_features.csv")
MODEL_DIR = Path("models")
MODEL_DIR.mkdir(parents=True, exist_ok=True)

TEST_SIZE            = 0.2
RANDOM_STATE         = 42
CORR_THRESHOLD       = 0.95
SKEW_THRESHOLD       = 1.0
TOP_K_FEATURES       = 30
USE_SCALING          = False
RARE_CLASS_THRESHOLD = 50
RARE_CLASS_LABEL     = -1
CV_FOLDS             = 5      # ← cross-validation folds

LEAKAGE_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Variance",
]


# =============================
# 1. LOAD + CLEAN
# =============================
def load_data():
    df = pd.read_csv(DATA_PATH, low_memory=False)
    df.columns = df.columns.str.strip()

    print("Dataset loaded:", df.shape)

    df = df.replace([np.inf, -np.inf], np.nan)

    if "Flow Duration" in df.columns:
        df = df[df["Flow Duration"] > 0]

    df = df.drop_duplicates()
    df = df.drop(columns=["Fwd Header Length.1"], errors="ignore")
    df = df.dropna()

    print("After cleaning:", df.shape)
    print("\nTop missing values:")
    print(df.isnull().sum().sort_values(ascending=False).head(10))

    return df


# =============================
# 2. REMOVE LEAKAGE FEATURES
# =============================
def remove_leakage_features(df):
    before = set(df.columns)
    df = df.drop(columns=LEAKAGE_FEATURES, errors="ignore")
    after = set(df.columns)

    actually_removed = before - after
    not_found        = set(LEAKAGE_FEATURES) - actually_removed

    print(f"\n[Leakage Removal] Successfully removed: {sorted(actually_removed)}")

    if not_found:
        print(f"[Leakage Removal] WARNING — not found: {sorted(not_found)}")
    else:
        print("[Leakage Removal] All target leakage columns removed successfully.")

    survivors = [c for c in LEAKAGE_FEATURES if c in df.columns]
    if survivors:
        raise RuntimeError(f"LEAKAGE COLUMNS STILL PRESENT: {survivors}")

    print(f"[Leakage Removal] Schema after removal: {df.shape}")
    return df


# =============================
# 3. FEATURE ENGINEERING
# =============================
def create_engineered_features(df):
    df = df.copy()

    if {"Total Fwd Packets", "Total Backward Packets"}.issubset(df.columns):
        df["Fwd_Bwd_Packet_Ratio"] = df["Total Fwd Packets"] / (df["Total Backward Packets"] + 1)

    if {"Total Length of Fwd Packets", "Total Length of Bwd Packets"}.issubset(df.columns):
        df["Fwd_Bwd_Byte_Ratio"] = (
            df["Total Length of Fwd Packets"] / (df["Total Length of Bwd Packets"] + 1)
        )

    if {
        "Total Length of Fwd Packets", "Total Length of Bwd Packets",
        "Total Fwd Packets", "Total Backward Packets",
    }.issubset(df.columns):
        total_bytes   = df["Total Length of Fwd Packets"] + df["Total Length of Bwd Packets"]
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


# =============================
# 4. PREPARE X / y
# =============================
def prepare_features(df):
    if "Label" not in df.columns:
        raise Exception("Label column not found!")

    y = df["Label"].astype(int)
    X = df.drop(columns=["Label"])

    X = X.select_dtypes(include=[np.number]).copy()
    X = X.replace([np.inf, -np.inf], np.nan)
    X = X.fillna(0)

    print("\nFeatures shape:", X.shape)
    print("\nLabel distribution:")
    print(y.value_counts().sort_index())

    return X, y


# =============================
# 4b. MERGE ULTRA-RARE CLASSES
# =============================
def merge_rare_classes(y):
    counts       = y.value_counts()
    rare_classes = counts[counts < RARE_CLASS_THRESHOLD].index.tolist()

    print(f"\n[Rare Class Merge] Threshold: < {RARE_CLASS_THRESHOLD} samples")
    print(f"[Rare Class Merge] Classes merged → {RARE_CLASS_LABEL}: {sorted(rare_classes)}")
    print(f"[Rare Class Merge] Sample counts: { {c: counts[c] for c in rare_classes} }")

    y_merged = y.copy()
    y_merged[y_merged.isin(rare_classes)] = RARE_CLASS_LABEL

    print(f"[Rare Class Merge] Updated label distribution:")
    print(y_merged.value_counts().sort_index())

    return y_merged


# =============================
# 5. STRATIFIED TIME-BASED SPLIT
# =============================
def split_data(X, y):
    X = X.copy()
    y = y.copy()
    X["__label__"]    = y.values
    X["__orig_idx__"] = np.arange(len(X))

    train_parts = []
    test_parts  = []

    for cls in y.unique():
        cls_mask = X["__label__"] == cls
        cls_df   = X[cls_mask]
        n        = len(cls_df)
        n_test   = max(1, int(n * TEST_SIZE))
        train_parts.append(cls_df.iloc[:-n_test])
        test_parts.append(cls_df.iloc[-n_test:])

    train_df = pd.concat(train_parts).sort_values("__orig_idx__").drop(
        columns=["__label__", "__orig_idx__"]
    )
    test_df = pd.concat(test_parts).sort_values("__orig_idx__").drop(
        columns=["__label__", "__orig_idx__"]
    )

    X_train = train_df
    X_test  = test_df
    y_train = y.loc[train_df.index]
    y_test  = y.loc[test_df.index]

    print(f"\nTrain size: {len(X_train)}")
    print(f"Test size:  {len(X_test)}")
    print("Split method: stratified time-based (per-class temporal ordering)")
    print("\nClass distribution in test set:")
    print(y_test.value_counts().sort_index())

    return X_train, X_test, y_train, y_test


# =============================
# 6. REMOVE CONSTANT FEATURES
# =============================
def remove_constant_features(X_train, X_test):
    constant_cols = [
        col for col in X_train.columns
        if X_train[col].nunique(dropna=False) <= 1
    ]

    if constant_cols:
        print(f"Removing {len(constant_cols)} constant features")
        X_train = X_train.drop(columns=constant_cols)
        X_test  = X_test.drop(columns=constant_cols)

    return X_train, X_test, constant_cols


# =============================
# 7. REMOVE HIGHLY CORRELATED FEATURES
# =============================
def remove_correlated_features(X_train, X_test, threshold=CORR_THRESHOLD):
    print("Checking feature correlations on training data...")

    corr_matrix = X_train.corr().abs()
    upper = corr_matrix.where(
        np.triu(np.ones(corr_matrix.shape), k=1).astype(bool)
    )

    correlated_cols = [
        col for col in upper.columns if any(upper[col] > threshold)
    ]

    if correlated_cols:
        print(f"Removing {len(correlated_cols)} highly correlated features")
        X_train = X_train.drop(columns=correlated_cols)
        X_test  = X_test.drop(columns=correlated_cols)

    return X_train, X_test, correlated_cols


# =============================
# 8. REDUCE SKEWNESS
# =============================
def reduce_skewness(X_train, X_test, threshold=SKEW_THRESHOLD):
    skewness    = X_train.skew(numeric_only=True).abs()
    skewed_cols = [col for col in skewness.index if skewness[col] > threshold]

    transform_cols = [
        col for col in skewed_cols
        if (X_train[col] >= 0).all() and (X_test[col] >= 0).all()
    ]

    if transform_cols:
        print(f"Applying log1p to {len(transform_cols)} skewed features")
        for col in transform_cols:
            X_train[col] = np.log1p(X_train[col])
            X_test[col]  = np.log1p(X_test[col])

    return X_train, X_test, transform_cols


# =============================
# 9. OPTIONAL SCALING
# =============================
def scale_features(X_train, X_test):
    if not USE_SCALING:
        return X_train, X_test, None

    scaler = StandardScaler()
    X_train_scaled = pd.DataFrame(
        scaler.fit_transform(X_train),
        columns=X_train.columns,
        index=X_train.index,
    )
    X_test_scaled = pd.DataFrame(
        scaler.transform(X_test),
        columns=X_test.columns,
        index=X_test.index,
    )

    return X_train_scaled, X_test_scaled, scaler


# =============================
# 10. TRAIN MODEL
# =============================
def train_model(X_train, y_train):
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=25,
        min_samples_split=10,
        min_samples_leaf=4,
        class_weight="balanced_subsample",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )

    model.fit(X_train, y_train)
    print("Model training complete.")
    return model


# =============================
# 11. CROSS-VALIDATION  ← NEW
# =============================
def cross_validate_model(X_train, y_train, selected_features, n_folds=CV_FOLDS):
    """
    Runs stratified k-fold cross-validation on the training set using only
    the selected top-K features. Reports per-fold and summary statistics.

    NOTE: Uses a subset of X_train for speed — CV is for validation,
    not final model training.
    """
    sep = "=" * 62
    print(f"\n{sep}")
    print(f"  CROSS-VALIDATION  ({n_folds}-Fold Stratified)")
    print(f"  Features used : {len(selected_features)}")
    print(f"  Train samples : {len(X_train)}")
    print(f"  Warning       : Each fold trains a full RF — expect ~{n_folds}x training time")
    print(sep)

    X_cv = X_train[selected_features].values
    y_cv = y_train.values

    skf = StratifiedKFold(
        n_splits=n_folds,
        shuffle=True,
        random_state=RANDOM_STATE,
    )

    # Metrics to track per fold
    fold_metrics = {
        "accuracy":          [],
        "balanced_accuracy": [],
        "macro_f1":          [],
        "weighted_f1":       [],
        "duration_s":        [],
    }

    header = (
        f"  {'Fold':<6}  {'Accuracy':>10}  {'Bal.Acc':>10}  "
        f"{'Macro F1':>10}  {'Wtd F1':>10}  {'Time':>8}"
    )
    divider = "  " + "-" * 60
    print(f"\n{header}")
    print(divider)

    for fold_idx, (train_idx, val_idx) in enumerate(skf.split(X_cv, y_cv), start=1):

        X_fold_train = X_cv[train_idx]
        y_fold_train = y_cv[train_idx]
        X_fold_val   = X_cv[val_idx]
        y_fold_val   = y_cv[val_idx]

        fold_start = time.time()

        # Train fold model with same hyperparameters as final model
        fold_model = RandomForestClassifier(
            n_estimators=200,
            max_depth=25,
            min_samples_split=10,
            min_samples_leaf=4,
            class_weight="balanced_subsample",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )
        fold_model.fit(X_fold_train, y_fold_train)
        y_fold_pred = fold_model.predict(X_fold_val)

        fold_duration = time.time() - fold_start

        # Compute metrics
        acc     = accuracy_score(y_fold_val, y_fold_pred)
        bal_acc = balanced_accuracy_score(y_fold_val, y_fold_pred)
        mac_f1  = f1_score(y_fold_val, y_fold_pred, average="macro",    zero_division=0)
        wgt_f1  = f1_score(y_fold_val, y_fold_pred, average="weighted", zero_division=0)

        fold_metrics["accuracy"].append(acc)
        fold_metrics["balanced_accuracy"].append(bal_acc)
        fold_metrics["macro_f1"].append(mac_f1)
        fold_metrics["weighted_f1"].append(wgt_f1)
        fold_metrics["duration_s"].append(fold_duration)

        print(
            f"  Fold {fold_idx:<3}  "
            f"{acc:>10.4f}  "
            f"{bal_acc:>10.4f}  "
            f"{mac_f1:>10.4f}  "
            f"{wgt_f1:>10.4f}  "
            f"{fold_duration:>7.1f}s"
        )

    # Summary statistics
    print(divider)
    for label, key in [
        ("Mean  ", "accuracy"),
        ("Std   ", "accuracy"),
    ]:
        pass  # printed below in combined format

    def summary(key):
        vals = fold_metrics[key]
        return np.mean(vals), np.std(vals)

    acc_m,     acc_s     = summary("accuracy")
    bal_m,     bal_s     = summary("balanced_accuracy")
    mac_m,     mac_s     = summary("macro_f1")
    wgt_m,     wgt_s     = summary("weighted_f1")
    dur_m,     dur_s     = summary("duration_s")
    total_dur             = sum(fold_metrics["duration_s"])

    print(
        f"  {'Mean':<6}  "
        f"{acc_m:>10.4f}  "
        f"{bal_m:>10.4f}  "
        f"{mac_m:>10.4f}  "
        f"{wgt_m:>10.4f}  "
        f"{dur_m:>7.1f}s"
    )
    print(
        f"  {'Std':<6}  "
        f"{acc_s:>10.4f}  "
        f"{bal_s:>10.4f}  "
        f"{mac_s:>10.4f}  "
        f"{wgt_s:>10.4f}  "
        f"{'':>8}"
    )

    print(f"\n  Total CV duration : {total_dur:.1f}s  ({total_dur/60:.1f} min)")
    print(sep)

    # Save CV results to models/ for reference
    cv_results = {
        "n_folds":           n_folds,
        "features_used":     selected_features,
        "per_fold":          {
            k: [round(v, 6) for v in vals]
            for k, vals in fold_metrics.items()
        },
        "summary": {
            "accuracy":          {"mean": round(acc_m, 6), "std": round(acc_s, 6)},
            "balanced_accuracy": {"mean": round(bal_m, 6), "std": round(bal_s, 6)},
            "macro_f1":          {"mean": round(mac_m, 6), "std": round(mac_s, 6)},
            "weighted_f1":       {"mean": round(wgt_m, 6), "std": round(wgt_s, 6)},
        },
    }

    import json
    cv_path = MODEL_DIR / "cv_results.json"
    with open(cv_path, "w") as f:
        json.dump(cv_results, f, indent=2)
    print(f"  CV results saved → {cv_path}")

    return cv_results


# =============================
# 12. FEATURE SELECTION
# =============================
def select_top_features(model, X_train, top_k=TOP_K_FEATURES):
    importances = pd.Series(
        model.feature_importances_, index=X_train.columns
    ).sort_values(ascending=False)

    top_k = min(top_k, len(importances))
    selected_features = importances.head(top_k).index.tolist()

    print(f"\nTop {top_k} Important Features:")
    print(importances.head(top_k))

    leakage_survivors = [f for f in selected_features if f in LEAKAGE_FEATURES]
    if leakage_survivors:
        raise RuntimeError(
            f"LEAKAGE FEATURES SURVIVED INTO SELECTION: {leakage_survivors}\n"
            "Check your remove_leakage_features() step."
        )

    return selected_features, importances


# =============================
# 13. EVALUATION
# =============================
def evaluate_model(model, X_test, y_test):
    y_pred = model.predict(X_test)

    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, zero_division=0))

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    print("\nAccuracy        :", accuracy_score(y_test, y_pred))
    print("Balanced Accuracy:", balanced_accuracy_score(y_test, y_pred))
    print("Macro F1        :", f1_score(y_test, y_pred, average="macro",    zero_division=0))
    print("Weighted F1     :", f1_score(y_test, y_pred, average="weighted", zero_division=0))

    try:
        y_proba = model.predict_proba(X_test)
        if len(np.unique(y_test)) > 2:
            roc_auc = roc_auc_score(y_test, y_proba, multi_class="ovr", average="macro")
        else:
            roc_auc = roc_auc_score(y_test, y_proba[:, 1])
        print("ROC-AUC (macro, OVR):", roc_auc)
    except Exception as e:
        print("ROC-AUC unavailable:", e)


# =============================
# 14. SAVE ARTIFACTS
# =============================
def save_artifacts(model, selected_features, preprocess_info, scaler=None):
    joblib.dump(model,             MODEL_DIR / "ids_model.pkl")
    joblib.dump(selected_features, MODEL_DIR / "feature_names.pkl")
    joblib.dump(preprocess_info,   MODEL_DIR / "preprocess_info.pkl")

    if scaler is not None:
        joblib.dump(scaler, MODEL_DIR / "scaler.pkl")

    print("\nArtifacts saved:")
    for name in ["ids_model.pkl", "feature_names.pkl", "preprocess_info.pkl"]:
        print(f"  - {MODEL_DIR / name}")
    if scaler is not None:
        print(f"  - {MODEL_DIR / 'scaler.pkl'}")


# =============================
# 15. SAVE RAW TEST SPLIT
# =============================
def save_test_split(X_test_raw, y_test):
    test_dir = Path("data/processed")
    test_dir.mkdir(parents=True, exist_ok=True)

    test_df = X_test_raw.copy()
    test_df["Label"] = y_test.values

    out_path = test_dir / "test_split.csv"
    test_df.to_csv(out_path, index=False)

    print(f"\nRaw test split saved → {out_path}")
    print(f"  Rows    : {len(test_df)}")
    print(f"  Columns : {test_df.shape[1]} ({X_test_raw.shape[1]} features + Label)")
    print(f"\n  Label distribution:")
    print(test_df["Label"].value_counts().sort_index())


# =============================
# MAIN PIPELINE
# =============================
def main():
    total_start = time.time()

    # 1. Load and clean
    df = load_data()

    # 2. Remove leakage features
    df = remove_leakage_features(df)

    # 3. Engineer features
    df = create_engineered_features(df)

    # 4. Prepare X / y
    X, y = prepare_features(df)

    # 4b. Merge ultra-rare classes
    y = merge_rare_classes(y)

    # 5. Stratified time-based split
    X_train, X_test, y_train, y_test = split_data(X, y)

    # Save raw test split immediately after split
    save_test_split(X_test, y_test)

    # 6. Remove constant features
    X_train, X_test, constant_cols = remove_constant_features(X_train, X_test)

    # 7. Remove correlated features
    X_train, X_test, correlated_cols = remove_correlated_features(X_train, X_test)

    # 8. Reduce skewness
    X_train, X_test, skewed_cols = reduce_skewness(X_train, X_test)

    # 9. Optional scaling
    X_train, X_test, scaler = scale_features(X_train, X_test)

    # 10. Stage 1: preliminary model for feature importance ranking
    print("\n[Stage 1] Training preliminary model for feature selection...")
    preliminary_model = train_model(X_train, y_train)

    # 11. Select top-K features
    selected_features, _ = select_top_features(preliminary_model, X_train, top_k=TOP_K_FEATURES)

    # 12. Cross-validation on selected features  ← NEW
    cv_results = cross_validate_model(X_train, y_train, selected_features, n_folds=CV_FOLDS)

    # 13. Stage 2: final model on top-K features
    print("\n[Stage 2] Training final model on selected features...")
    final_model = train_model(X_train[selected_features], y_train)

    # 14. Evaluate on held-out test set
    print("\n[Final Evaluation] Held-out test set:")
    evaluate_model(final_model, X_test[selected_features], y_test)

    # 15. Save artifacts
    preprocess_info = {
        "constant_cols_dropped":    constant_cols,
        "correlated_cols_dropped":  correlated_cols,
        "skewed_cols_transformed":  skewed_cols,
        "selected_features":        selected_features,
        "use_scaling":              USE_SCALING,
        "corr_threshold":           CORR_THRESHOLD,
        "skew_threshold":           SKEW_THRESHOLD,
        "leakage_features_removed": LEAKAGE_FEATURES,
        "rare_class_threshold":     RARE_CLASS_THRESHOLD,
        "rare_class_label":         RARE_CLASS_LABEL,
        "cv_folds":                 CV_FOLDS,
        "cv_macro_f1_mean":         round(cv_results["summary"]["macro_f1"]["mean"], 6),
        "cv_macro_f1_std":          round(cv_results["summary"]["macro_f1"]["std"],  6),
    }

    save_artifacts(final_model, selected_features, preprocess_info, scaler=scaler)

    # 16. Total runtime
    total_duration = time.time() - total_start
    print(f"\n{'='*62}")
    print(f"  Total pipeline duration: {total_duration:.1f}s  ({total_duration/60:.1f} min)")
    print(f"{'='*62}")


if __name__ == "__main__":
    main()
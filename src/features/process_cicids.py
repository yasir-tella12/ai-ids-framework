
#process_cicids.py
import pandas as pd
from pathlib import Path
from sklearn.preprocessing import LabelEncoder


# -----------------------------
# 1. Load and merge all CSVs
# -----------------------------
def load_and_merge_data(data_dir):
    all_files = list(Path(data_dir).glob("*.csv"))

    if not all_files:
        raise Exception(f"No CSV files found in {data_dir}")

    df_list = []
    for file in all_files:
        print(f"Loading {file.name}...")
        df = pd.read_csv(file)
        df_list.append(df)

    combined_df = pd.concat(df_list, ignore_index=True)
    return combined_df


# -----------------------------
# 2. Clean dataset
# -----------------------------
def clean_data(df):
    print("Cleaning data...")

    # Normalize column names
    df.columns = df.columns.str.strip()

    # Replace infinite values
    df.replace([float("inf"), float("-inf")], pd.NA, inplace=True)

    # Drop rows with missing values
    df.dropna(inplace=True)

    print(f"After cleaning: {df.shape}")
    return df


# -----------------------------
# 3. Process labels (MULTI-CLASS)
# -----------------------------
def process_labels(df):
    print("Processing labels (multi-class)...")

    if 'Label' not in df.columns:
        raise Exception(f"Label column not found! Columns are: {df.columns}")

    # Encode attack types into numbers
    le = LabelEncoder()
    df['Label'] = le.fit_transform(df['Label'])

    # Print mapping (VERY IMPORTANT for understanding)
    print("\nLabel Mapping:")
    for i, cls in enumerate(le.classes_):
        print(f"{i} → {cls}")

    return df, le


# -----------------------------
# MAIN PIPELINE
# -----------------------------
def main():
    raw_path = Path("data/raw/cicids2017")
    output_path = Path("data/processed/cicids_features.csv")

    # Load data
    df = load_and_merge_data(raw_path)
    print(f"Combined shape: {df.shape}")

    # Clean
    df = clean_data(df)

    # Process labels (MULTI-CLASS)
    df, label_encoder = process_labels(df)

    # Save processed dataset
    print("Saving processed dataset...")
    df.to_csv(output_path, index=False)

    print("\nDone ✅")
    print(f"Saved to: {output_path}")
    print(f"Final shape: {df.shape}")


if __name__ == "__main__":
    main()
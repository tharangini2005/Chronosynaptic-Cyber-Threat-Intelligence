import os
import pandas as pd
import numpy as np

# ============================================
# CICIDS2017 DATA PREPROCESSING
# ============================================

RAW_PATH = "dataset/raw"
PROCESSED_PATH = "dataset/processed"

os.makedirs(PROCESSED_PATH, exist_ok=True)

print("=" * 70)
print("       CICIDS2017 DATA PREPROCESSING")
print("=" * 70)

# ------------------------------------------------
# Get CSV files
# ------------------------------------------------

csv_files = [
    file for file in os.listdir(RAW_PATH)
    if file.lower().endswith(".csv")
]

print(f"\nCSV files found: {len(csv_files)}")

# ------------------------------------------------
# Process each file
# ------------------------------------------------

processed_files = []

for file in csv_files:

    input_path = os.path.join(RAW_PATH, file)

    print("\n" + "-" * 70)
    print("Processing:", file)
    print("-" * 70)

    try:

        # Read CSV
        df = pd.read_csv(input_path)

        print("Original rows:", len(df))

        # ----------------------------------------
        # 1. Clean column names
        # ----------------------------------------

        df.columns = df.columns.str.strip()

        # ----------------------------------------
        # 2. Remove duplicate rows
        # ----------------------------------------

        before_duplicates = len(df)

        df = df.drop_duplicates()

        removed_duplicates = (
            before_duplicates - len(df)
        )

        print("Duplicates removed:", removed_duplicates)

        # ----------------------------------------
        # 3. Replace infinity values
        # ----------------------------------------

        df = df.replace(
            [np.inf, -np.inf],
            np.nan
        )

        # ----------------------------------------
        # 4. Remove rows containing NaN
        # ----------------------------------------

        before_missing = len(df)

        df = df.dropna()

        removed_missing = (
            before_missing - len(df)
        )

        print("Rows with missing/infinite values removed:",
              removed_missing)

        # ----------------------------------------
        # 5. Clean Label column
        # ----------------------------------------

        if "Label" not in df.columns:

            print("WARNING: Label column not found.")
            continue

        df["Label"] = (
            df["Label"]
            .astype(str)
            .str.strip()
        )

        # ----------------------------------------
        # Save processed file
        # ----------------------------------------

        output_path = os.path.join(
            PROCESSED_PATH,
            "cleaned_" + file
        )

        df.to_csv(
            output_path,
            index=False
        )

        processed_files.append(output_path)

        print("Final rows:", len(df))
        print("Saved:", output_path)

    except Exception as e:

        print("ERROR:", e)


# ------------------------------------------------
# Summary
# ------------------------------------------------

print("\n" + "=" * 70)
print("PREPROCESSING COMPLETED")
print("=" * 70)

print("\nProcessed files:")

for file in processed_files:
    print(" -", file)

print("\nTotal processed files:", len(processed_files))
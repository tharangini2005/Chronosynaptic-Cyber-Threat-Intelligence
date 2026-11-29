import os
import pandas as pd
import numpy as np

# ============================================================
# PREPARE CICIDS2017 TRAINING DATA
# ============================================================

PROCESSED_PATH = "dataset/processed"
OUTPUT_PATH = "dataset/processed/training_dataset.csv"

# Maximum number of samples per class
MAX_SAMPLES_PER_CLASS = 100000

print("=" * 70)
print("       PREPARING ML TRAINING DATA")
print("=" * 70)

# ------------------------------------------------------------
# Find processed CSV files
# ------------------------------------------------------------

csv_files = [
    file for file in os.listdir(PROCESSED_PATH)
    if file.lower().endswith(".csv")
    and file.startswith("cleaned_")
]

print("\nProcessed CSV files found:", len(csv_files))

all_data = []

# ------------------------------------------------------------
# Read files
# ------------------------------------------------------------

for file in csv_files:

    file_path = os.path.join(PROCESSED_PATH, file)

    print("\nReading:", file)

    df = pd.read_csv(file_path)

    print("Rows:", len(df))

    # Make sure Label exists
    if "Label" not in df.columns:
        print("WARNING: Label column not found.")
        continue

    # Clean label values
    df["Label"] = (
        df["Label"]
        .astype(str)
        .str.strip()
    )

    all_data.append(df)


# ------------------------------------------------------------
# Combine all datasets
# ------------------------------------------------------------

print("\nCombining datasets...")

data = pd.concat(
    all_data,
    ignore_index=True
)

print("Combined rows:", len(data))
print("Columns:", len(data.columns))


# ------------------------------------------------------------
# Clean labels
# ------------------------------------------------------------

data["Label"] = (
    data["Label"]
    .str.replace("�", "-", regex=False)
    .str.strip()
)

# ------------------------------------------------------------
# Display original class distribution
# ------------------------------------------------------------

print("\nOriginal class distribution:")
print(data["Label"].value_counts())


# ------------------------------------------------------------
# Remove extremely rare classes for first model
# ------------------------------------------------------------

class_counts = data["Label"].value_counts()

valid_classes = class_counts[
    class_counts >= 100
].index

data = data[
    data["Label"].isin(valid_classes)
]

print("\nClasses retained:")
print(data["Label"].value_counts())


# ------------------------------------------------------------
# Balance classes
# ------------------------------------------------------------

print("\nBalancing classes...")

balanced_data = []

for label in sorted(data["Label"].unique()):

    class_data = data[
        data["Label"] == label
    ]

    if len(class_data) > MAX_SAMPLES_PER_CLASS:

        class_data = class_data.sample(
            n=MAX_SAMPLES_PER_CLASS,
            random_state=42
        )

    balanced_data.append(class_data)


data = pd.concat(
    balanced_data,
    ignore_index=True
)


# ------------------------------------------------------------
# Shuffle
# ------------------------------------------------------------

data = data.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)


# ------------------------------------------------------------
# Replace infinity values
# ------------------------------------------------------------

data = data.replace(
    [np.inf, -np.inf],
    np.nan
)

# Remove remaining invalid rows

data = data.dropna()


# ------------------------------------------------------------
# Final class distribution
# ------------------------------------------------------------

print("\nFinal class distribution:")
print(data["Label"].value_counts())

print("\nFinal number of rows:", len(data))
print("Final number of columns:", len(data.columns))


# ------------------------------------------------------------
# Save
# ------------------------------------------------------------

data.to_csv(
    OUTPUT_PATH,
    index=False
)

print("\nTraining dataset saved to:")
print(OUTPUT_PATH)

print("\n" + "=" * 70)
print("TRAINING DATA PREPARATION COMPLETED")
print("=" * 70)
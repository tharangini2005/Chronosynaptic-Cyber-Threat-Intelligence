import os
import pandas as pd

# ============================================
# CICIDS2017 DATASET INSPECTION
# ============================================

DATASET_PATH = "dataset/raw"

print("=" * 70)
print("       AI CYBER THREAT DETECTION PROJECT")
print("             CICIDS2017 DATASET")
print("=" * 70)

# Get all CSV files
csv_files = [
    file for file in os.listdir(DATASET_PATH)
    if file.lower().endswith(".csv")
]

if not csv_files:
    print("\nERROR: No CSV files found!")
    print("Check that the files are inside:")
    print("dataset/raw")
    exit()

print(f"\nNumber of CSV files found: {len(csv_files)}")

print("\nFiles:")
for file in csv_files:
    print(" -", file)

# ============================================
# Inspect each file
# ============================================

for file in csv_files:

    file_path = os.path.join(DATASET_PATH, file)

    print("\n" + "=" * 70)
    print("FILE:", file)
    print("=" * 70)

    try:
        df = pd.read_csv(file_path)

        print("\nRows:", len(df))
        print("Columns:", len(df.columns))

        print("\nFirst 5 rows:")
        print(df.head())

        print("\nColumn names:")
        for column in df.columns:
            print(" -", column)

        # Find label column
        label_columns = [
            column for column in df.columns
            if column.strip().lower() == "label"
        ]

        if label_columns:

            label_column = label_columns[0]

            print("\nAttack/Traffic Labels:")
            print(df[label_column].value_counts())

        else:
            print("\nWARNING: Label column not found.")

        # Missing values
        missing_values = df.isnull().sum().sum()

        print("\nTotal missing values:", missing_values)

        # Duplicate rows
        duplicate_rows = df.duplicated().sum()

        print("Duplicate rows:", duplicate_rows)

    except Exception as e:

        print("\nERROR while reading file:")
        print(e)

print("\n" + "=" * 70)
print("DATASET INSPECTION COMPLETED")
print("=" * 70)
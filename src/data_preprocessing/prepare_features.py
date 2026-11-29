import os
import pandas as pd
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
import joblib


# ============================================================
# FEATURE PREPARATION
# ============================================================

DATASET_PATH = "dataset/processed/training_dataset.csv"
OUTPUT_DIR = "dataset/processed"

print("=" * 70)
print("          CICIDS2017 FEATURE PREPARATION")
print("=" * 70)


# ------------------------------------------------------------
# 1. Load training dataset
# ------------------------------------------------------------

print("\nLoading dataset...")

df = pd.read_csv(DATASET_PATH)

print("Rows:", len(df))
print("Columns:", len(df.columns))


# ------------------------------------------------------------
# 2. Clean column names
# ------------------------------------------------------------

df.columns = df.columns.str.strip()


# ------------------------------------------------------------
# 3. Separate target
# ------------------------------------------------------------

if "Label" not in df.columns:
    raise ValueError("Label column not found!")

X = df.drop(columns=["Label"])
y = df["Label"]


# ------------------------------------------------------------
# 4. Convert feature columns to numeric
# ------------------------------------------------------------

print("\nConverting features to numeric...")

X = X.apply(pd.to_numeric, errors="coerce")


# ------------------------------------------------------------
# 5. Replace infinity
# ------------------------------------------------------------

X = X.replace(
    [np.inf, -np.inf],
    np.nan
)


# ------------------------------------------------------------
# 6. Remove rows with invalid feature values
# ------------------------------------------------------------

valid_rows = X.notna().all(axis=1)

X = X.loc[valid_rows].reset_index(drop=True)
y = y.loc[valid_rows].reset_index(drop=True)

print("Rows after numeric validation:", len(X))


# ------------------------------------------------------------
# 7. Remove constant features
# ------------------------------------------------------------

constant_columns = [
    column
    for column in X.columns
    if X[column].nunique(dropna=False) <= 1
]

print("\nConstant features found:")

for column in constant_columns:
    print(" -", column)

X = X.drop(
    columns=constant_columns
)


# ------------------------------------------------------------
# 8. Remove duplicate columns
# ------------------------------------------------------------

duplicate_columns = []

columns = X.columns

for i in range(len(columns)):

    for j in range(i + 1, len(columns)):

        if X[columns[i]].equals(X[columns[j]]):

            duplicate_columns.append(
                columns[j]
            )


duplicate_columns = list(
    set(duplicate_columns)
)

print("\nDuplicate features found:")

for column in duplicate_columns:
    print(" -", column)

X = X.drop(
    columns=duplicate_columns
)


# ------------------------------------------------------------
# 9. Encode labels
# ------------------------------------------------------------

print("\nEncoding attack labels...")

label_encoder = LabelEncoder()

y_encoded = label_encoder.fit_transform(y)


print("\nLabel mapping:")

for number, label in enumerate(
    label_encoder.classes_
):
    print(f"{number} -> {label}")


# ------------------------------------------------------------
# 10. Stratified train/test split
# ------------------------------------------------------------

print("\nCreating train/test split...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y_encoded,
    test_size=0.20,
    random_state=42,
    stratify=y_encoded
)


print("\nTraining samples:", len(X_train))
print("Testing samples:", len(X_test))
print("Features:", len(X.columns))


# ------------------------------------------------------------
# 11. Save datasets
# ------------------------------------------------------------

print("\nSaving prepared datasets...")


X_train.to_csv(
    os.path.join(
        OUTPUT_DIR,
        "X_train.csv"
    ),
    index=False
)

X_test.to_csv(
    os.path.join(
        OUTPUT_DIR,
        "X_test.csv"
    ),
    index=False
)

pd.DataFrame(
    {"Label": y_train}
).to_csv(
    os.path.join(
        OUTPUT_DIR,
        "y_train.csv"
    ),
    index=False
)

pd.DataFrame(
    {"Label": y_test}
).to_csv(
    os.path.join(
        OUTPUT_DIR,
        "y_test.csv"
    ),
    index=False
)


# ------------------------------------------------------------
# 12. Save label encoder
# ------------------------------------------------------------

joblib.dump(
    label_encoder,
    "models/label_encoder.pkl"
)


# ------------------------------------------------------------
# 13. Save feature names
# ------------------------------------------------------------

feature_names = list(X.columns)

joblib.dump(
    feature_names,
    "models/feature_names.pkl"
)


# ------------------------------------------------------------
# Final report
# ------------------------------------------------------------

print("\n" + "=" * 70)
print("FEATURE PREPARATION COMPLETED")
print("=" * 70)

print("\nFinal features:", len(feature_names))
print("Training rows:", len(X_train))
print("Testing rows:", len(X_test))

print("\nFiles created:")

print(" - dataset/processed/X_train.csv")
print(" - dataset/processed/X_test.csv")
print(" - dataset/processed/y_train.csv")
print(" - dataset/processed/y_test.csv")
print(" - models/label_encoder.pkl")
print(" - models/feature_names.pkl")

print("\n" + "=" * 70)
import joblib
import pandas as pd
import numpy as np

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

# ============================================================
# MODEL EVALUATION
# ============================================================

MODEL_PATH = "models/threat_detection_model.pkl"
ENCODER_PATH = "models/label_encoder.pkl"

X_TEST_PATH = "dataset/processed/X_test.csv"
Y_TEST_PATH = "dataset/processed/y_test.csv"

print("=" * 70)
print("             AI THREAT DETECTION")
print("                 MODEL EVALUATION")
print("=" * 70)


# ------------------------------------------------------------
# Load model
# ------------------------------------------------------------

print("\nLoading trained model...")

model = joblib.load(MODEL_PATH)

label_encoder = joblib.load(ENCODER_PATH)


# ------------------------------------------------------------
# Load test data
# ------------------------------------------------------------

print("Loading test data...")

X_test = pd.read_csv(X_TEST_PATH)
y_test = pd.read_csv(Y_TEST_PATH)["Label"]


print("\nTest samples:", len(X_test))
print("Features:", len(X_test.columns))


# ------------------------------------------------------------
# Predictions
# ------------------------------------------------------------

print("\nGenerating predictions...")

y_pred = model.predict(X_test)


# ------------------------------------------------------------
# Metrics
# ------------------------------------------------------------

accuracy = accuracy_score(
    y_test,
    y_pred
)

precision_macro = precision_score(
    y_test,
    y_pred,
    average="macro",
    zero_division=0
)

recall_macro = recall_score(
    y_test,
    y_pred,
    average="macro",
    zero_division=0
)

f1_macro = f1_score(
    y_test,
    y_pred,
    average="macro",
    zero_division=0
)


print("\n" + "=" * 70)
print("OVERALL PERFORMANCE")
print("=" * 70)

print(f"\nAccuracy       : {accuracy:.4f}")
print(f"Accuracy       : {accuracy * 100:.2f}%")

print(f"\nMacro Precision: {precision_macro:.4f}")
print(f"Macro Recall   : {recall_macro:.4f}")
print(f"Macro F1       : {f1_macro:.4f}")


# ------------------------------------------------------------
# Classification report
# ------------------------------------------------------------

class_names = label_encoder.classes_

print("\n" + "=" * 70)
print("CLASSIFICATION REPORT")
print("=" * 70)

print(
    classification_report(
        y_test,
        y_pred,
        labels=range(len(class_names)),
        target_names=class_names,
        zero_division=0
    )
)


# ------------------------------------------------------------
# Confusion matrix
# ------------------------------------------------------------

cm = confusion_matrix(
    y_test,
    y_pred
)

print("\n" + "=" * 70)
print("CONFUSION MATRIX")
print("=" * 70)

print(cm)


# ------------------------------------------------------------
# Save metrics
# ------------------------------------------------------------

metrics = pd.DataFrame({
    "Metric": [
        "Accuracy",
        "Macro Precision",
        "Macro Recall",
        "Macro F1"
    ],
    "Score": [
        accuracy,
        precision_macro,
        recall_macro,
        f1_macro
    ]
})

metrics.to_csv(
    "models/evaluation_metrics.csv",
    index=False
)

print("\nMetrics saved to:")
print("models/evaluation_metrics.csv")


print("\n" + "=" * 70)
print("MODEL EVALUATION COMPLETED")
print("=" * 70)
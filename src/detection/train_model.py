import os
import time

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)


# ============================================================
# AI CYBER THREAT DETECTION
# RANDOM FOREST TRAINING
# ============================================================

X_TRAIN_PATH = "dataset/processed/X_train.csv"
X_TEST_PATH = "dataset/processed/X_test.csv"

Y_TRAIN_PATH = "dataset/processed/y_train.csv"
Y_TEST_PATH = "dataset/processed/y_test.csv"

MODEL_PATH = "models/threat_detection_model.pkl"
ENCODER_PATH = "models/label_encoder.pkl"


print("=" * 70)
print("          AI CYBER THREAT DETECTION")
print("             RANDOM FOREST MODEL")
print("=" * 70)


# ------------------------------------------------------------
# 1. Load training data
# ------------------------------------------------------------

print("\nLoading training data...")

X_train = pd.read_csv(X_TRAIN_PATH)
X_test = pd.read_csv(X_TEST_PATH)

y_train = pd.read_csv(Y_TRAIN_PATH)["Label"]
y_test = pd.read_csv(Y_TEST_PATH)["Label"]

print("X_train:", X_train.shape)
print("X_test :", X_test.shape)

print("y_train:", y_train.shape)
print("y_test :", y_test.shape)


# ------------------------------------------------------------
# 2. Load label encoder
# ------------------------------------------------------------

label_encoder = joblib.load(ENCODER_PATH)

print("\nClasses:")

for index, label in enumerate(label_encoder.classes_):
    print(f"{index} -> {label}")


# ------------------------------------------------------------
# 3. Create Random Forest
# ------------------------------------------------------------

print("\nCreating Random Forest model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced_subsample"
)


# ------------------------------------------------------------
# 4. Train
# ------------------------------------------------------------

print("\nTraining model...")
print("This may take some time.")

start_time = time.time()

model.fit(
    X_train,
    y_train
)

training_time = time.time() - start_time

print(f"\nTraining completed in {training_time:.2f} seconds.")


# ------------------------------------------------------------
# 5. Predict test data
# ------------------------------------------------------------

print("\nMaking predictions...")

start_time = time.time()

y_pred = model.predict(X_test)

prediction_time = time.time() - start_time

print(
    f"Prediction completed in "
    f"{prediction_time:.2f} seconds."
)


# ------------------------------------------------------------
# 6. Accuracy
# ------------------------------------------------------------

accuracy = accuracy_score(
    y_test,
    y_pred
)

print("\n" + "=" * 70)
print("MODEL PERFORMANCE")
print("=" * 70)

print(
    f"\nAccuracy: {accuracy * 100:.2f}%"
)


# ------------------------------------------------------------
# 7. Classification report
# ------------------------------------------------------------

target_names = label_encoder.inverse_transform(
    sorted(set(y_test))
)

print("\nClassification Report:\n")

print(
    classification_report(
        y_test,
        y_pred,
        target_names=target_names,
        zero_division=0
    )
)


# ------------------------------------------------------------
# 8. Confusion matrix
# ------------------------------------------------------------

cm = confusion_matrix(
    y_test,
    y_pred
)

print("\nConfusion Matrix:\n")

print(cm)


# ------------------------------------------------------------
# 9. Feature importance
# ------------------------------------------------------------

feature_importance = pd.DataFrame({
    "Feature": X_train.columns,
    "Importance": model.feature_importances_
})

feature_importance = feature_importance.sort_values(
    by="Importance",
    ascending=False
)

print("\nTop 20 Important Features:\n")

print(
    feature_importance.head(20).to_string(
        index=False
    )
)


# ------------------------------------------------------------
# 10. Save model
# ------------------------------------------------------------

os.makedirs(
    "models",
    exist_ok=True
)

joblib.dump(
    model,
    MODEL_PATH
)

print("\nModel saved to:")

print(MODEL_PATH)


# ------------------------------------------------------------
# 11. Save feature importance
# ------------------------------------------------------------

feature_importance.to_csv(
    "models/feature_importance.csv",
    index=False
)

print("\nFeature importance saved to:")

print("models/feature_importance.csv")


print("\n" + "=" * 70)
print("          MODEL TRAINING COMPLETED")
print("=" * 70)
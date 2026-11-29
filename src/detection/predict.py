import joblib
import pandas as pd
import numpy as np


MODEL_PATH = "models/threat_detection_model.pkl"
ENCODER_PATH = "models/label_encoder.pkl"
FEATURES_PATH = "models/feature_names.pkl"

TEST_DATA_PATH = "dataset/processed/X_test.csv"


print("=" * 70)
print("       AI CYBER THREAT DETECTION")
print("             SINGLE EVENT TEST")
print("=" * 70)


# ------------------------------------------------------------
# Load model
# ------------------------------------------------------------

model = joblib.load(MODEL_PATH)

label_encoder = joblib.load(
    ENCODER_PATH
)

feature_names = joblib.load(
    FEATURES_PATH
)


# ------------------------------------------------------------
# Load one test sample
# ------------------------------------------------------------

test_data = pd.read_csv(
    TEST_DATA_PATH
)

sample = test_data.iloc[[0]].copy()


# ------------------------------------------------------------
# Make sure feature order is correct
# ------------------------------------------------------------

sample = sample[
    feature_names
]


# ------------------------------------------------------------
# Prediction
# ------------------------------------------------------------

prediction = model.predict(
    sample
)[0]


probabilities = model.predict_proba(
    sample
)[0]


# ------------------------------------------------------------
# Decode prediction
# ------------------------------------------------------------

predicted_label = label_encoder.inverse_transform(
    [prediction]
)[0]


confidence = np.max(
    probabilities
)


# ------------------------------------------------------------
# Output
# ------------------------------------------------------------

print("\nNetwork Event Analysis")
print("-" * 40)

print("Predicted Class :", predicted_label)

print(
    f"Confidence      : {confidence * 100:.2f}%"
)


print("\nClass Probabilities:")
print("-" * 40)


for class_index, probability in enumerate(
    probabilities
):

    class_name = label_encoder.inverse_transform(
        [class_index]
    )[0]

    print(
        f"{class_name:30s} "
        f"{probability * 100:.2f}%"
    )


print("\n" + "=" * 70)
print("PREDICTION COMPLETED")
print("=" * 70)
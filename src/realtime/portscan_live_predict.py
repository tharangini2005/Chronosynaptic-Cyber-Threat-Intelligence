import json
import joblib
from pathlib import Path
from collections import Counter

import pandas as pd


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

FEATURE_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_cicids_features.csv"
)

PACKET_FEATURE_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_packet_features.json"
)

MODEL_FILE = (
    PROJECT_ROOT
    / "models"
    / "threat_detection_model.pkl"
)

LABEL_ENCODER_FILE = (
    PROJECT_ROOT
    / "models"
    / "label_encoder.pkl"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_predictions.json"
)


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)
    print("       AI CYBER THREAT DETECTION")
    print("             LIVE FLOW PREDICTION")
    print("=" * 70)

    # ========================================================
    # CHECK REQUIRED FILES
    # ========================================================

    print("\nChecking required files...")

    required_files = [
        FEATURE_FILE,
        PACKET_FEATURE_FILE,
        MODEL_FILE,
        LABEL_ENCODER_FILE
    ]

    for file_path in required_files:

        if not file_path.exists():

            print("\nERROR: Required file not found:")
            print(file_path)

            return

        print(f"[OK] {file_path}")

    # ========================================================
    # LOAD RANDOM FOREST MODEL
    # ========================================================

    print("\nLoading Random Forest model...")

    try:

        # IMPORTANT:
        # Model was saved using joblib.dump()
        # Therefore it must be loaded using joblib.load()

        model = joblib.load(MODEL_FILE)

    except Exception as error:

        print("\nERROR loading model:")
        print(type(error).__name__)
        print(error)

        return

    print("Model loaded successfully.")
    print("Model type:", type(model))

    # ========================================================
    # LOAD LABEL ENCODER
    # ========================================================

    print("\nLoading label encoder...")

    try:

        # IMPORTANT:
        # Label encoder was also saved using joblib

        label_encoder = joblib.load(
            LABEL_ENCODER_FILE
        )

    except Exception as error:

        print("\nERROR loading label encoder:")
        print(type(error).__name__)
        print(error)

        return

    print("Label encoder loaded successfully.")

    # Show available classes

    try:

        print("\nAvailable attack classes:")

        for index, class_name in enumerate(
            label_encoder.classes_
        ):

            print(
                f"{index:02d}. {class_name}"
            )

    except Exception:

        print(
            "Warning: Could not display encoder classes."
        )

    # ========================================================
    # LOAD LIVE FEATURE MATRIX
    # ========================================================

    print("\nLoading live features...")

    try:

        X = pd.read_csv(
            FEATURE_FILE
        )

    except Exception as error:

        print("\nERROR reading feature CSV:")
        print(type(error).__name__)
        print(error)

        return

    print(
        f"Live flows : {len(X)}"
    )

    print(
        f"Features   : {len(X.columns)}"
    )

    # ========================================================
    # VALIDATE FEATURE MATRIX
    # ========================================================

    print("\nValidating feature matrix...")

    # Convert everything to numeric

    X = X.apply(
        pd.to_numeric,
        errors="coerce"
    )

    nan_count = int(
        X.isna().sum().sum()
    )

    infinite_count = int(
        X.isin(
            [float("inf"), float("-inf")]
        ).sum().sum()
    )

    print(
        f"NaN values       : {nan_count}"
    )

    print(
        f"Infinite values  : {infinite_count}"
    )

    if nan_count > 0:

        print("\nERROR: NaN values detected.")

        print(
            X.isna().sum()[
                X.isna().sum() > 0
            ]
        )

        return

    if infinite_count > 0:

        print("\nERROR: Infinite values detected.")

        return

    # ========================================================
    # LOAD FLOW METADATA
    # ========================================================

    print("\nLoading flow metadata...")

    try:

        with open(
            PACKET_FEATURE_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            flow_metadata = json.load(file)

    except Exception as error:

        print("\nERROR loading packet features:")
        print(type(error).__name__)
        print(error)

        return

    print(
        f"Metadata flows : {len(flow_metadata)}"
    )

    # ========================================================
    # VERIFY ROW COUNTS
    # ========================================================

    if len(flow_metadata) != len(X):

        print("\nERROR: Flow count mismatch.")

        print(
            f"Feature rows : {len(X)}"
        )

        print(
            f"Metadata rows: {len(flow_metadata)}"
        )

        return

    print(
        "Feature rows and metadata rows match."
    )

    # ========================================================
    # VERIFY MODEL FEATURE COUNT
    # ========================================================

    if hasattr(model, "n_features_in_"):

        expected_features = (
            model.n_features_in_
        )

        actual_features = len(X.columns)

        print(
            f"\nModel expects : {expected_features} features"
        )

        print(
            f"Input contains: {actual_features} features"
        )

        if expected_features != actual_features:

            print(
                "\nERROR: Feature count does not match model."
            )

            return

    # ========================================================
    # GENERATE PREDICTIONS
    # ========================================================

    print("\nGenerating predictions...")

    try:

        predictions = model.predict(X)

        probabilities = model.predict_proba(X)

    except Exception as error:

        print("\nERROR during prediction:")
        print(type(error).__name__)
        print(error)

        return

    print(
        "Predictions completed successfully."
    )

    # ========================================================
    # CREATE RESULTS
    # ========================================================

    results = []

    for index in range(len(X)):

        # ----------------------------------------------------
        # Encoded model prediction
        # ----------------------------------------------------

        encoded_prediction = predictions[index]

        # ----------------------------------------------------
        # Convert numpy integer to normal Python integer
        # ----------------------------------------------------

        try:

            encoded_prediction = int(
                encoded_prediction
            )

        except Exception:

            pass

        # ----------------------------------------------------
        # Convert encoded label to attack name
        # ----------------------------------------------------

        try:

            label = label_encoder.inverse_transform(
                [encoded_prediction]
            )[0]

        except Exception as error:

            print(
                "\nWARNING: Could not decode prediction:"
            )

            print(error)

            label = str(
                encoded_prediction
            )

        # ----------------------------------------------------
        # Prediction probabilities
        # ----------------------------------------------------

        probability_vector = probabilities[index]

        confidence = float(
            probability_vector.max()
        )

        confidence_percent = round(
            confidence * 100,
            2
        )

        # ----------------------------------------------------
        # Flow metadata
        # ----------------------------------------------------

        metadata = flow_metadata[index]

        source_ip = metadata.get(
            "source_ip"
        )

        source_port = metadata.get(
            "source_port"
        )

        destination_ip = metadata.get(
            "destination_ip"
        )

        destination_port = metadata.get(
            "destination_port"
        )

        protocol = metadata.get(
            "protocol"
        )

        # ----------------------------------------------------
        # Create result record
        # ----------------------------------------------------

        result = {

            "flow_id":
                index + 1,

            "source_ip":
                source_ip,

            "source_port":
                source_port,

            "destination_ip":
                destination_ip,

            "destination_port":
                destination_port,

            "protocol":
                protocol,

            "prediction":
                str(label),

            "confidence":
                confidence,

            "confidence_percent":
                confidence_percent
        }

        results.append(
            result
        )

    # ========================================================
    # SAVE PREDICTIONS
    # ========================================================

    print("\nSaving prediction results...")

    try:

        with open(
            OUTPUT_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                results,
                file,
                indent=4
            )

    except Exception as error:

        print("\nERROR saving prediction file:")
        print(type(error).__name__)
        print(error)

        return

    print(
        "Prediction results saved successfully."
    )

    print("\nSaved to:")
    print(OUTPUT_FILE)

    # ========================================================
    # PREDICTION SUMMARY
    # ========================================================

    prediction_counts = Counter(
        result["prediction"]
        for result in results
    )

    print("\n" + "=" * 70)
    print("                  PREDICTION SUMMARY")
    print("=" * 70)

    print(
        f"\nTotal flows analyzed: {len(results)}"
    )

    print("\nThreat classifications:")

    for label, count in prediction_counts.most_common():

        percentage = (
            count / len(results)
        ) * 100

        print(
            f"{label:<35} "
            f"{count:>4} flows "
            f"({percentage:>6.2f}%)"
        )

    # ========================================================
    # SHOW FIRST 10 PREDICTIONS
    # ========================================================

    print("\n" + "=" * 70)
    print("                  FIRST 10 PREDICTIONS")
    print("=" * 70)

    for result in results[:10]:

        print(
            f"\nFlow {result['flow_id']:03d}"
        )

        print(
            f"  Source      : "
            f"{result['source_ip']}:"
            f"{result['source_port']}"
        )

        print(
            f"  Destination : "
            f"{result['destination_ip']}:"
            f"{result['destination_port']}"
        )

        print(
            f"  Protocol    : "
            f"{result['protocol']}"
        )

        print(
            f"  Prediction  : "
            f"{result['prediction']}"
        )

        print(
            f"  Confidence  : "
            f"{result['confidence_percent']:.2f}%"
        )

    # ========================================================
    # HIGH CONFIDENCE THREATS
    # ========================================================

    print("\n" + "=" * 70)
    print("             HIGH-CONFIDENCE THREATS")
    print("=" * 70)

    high_confidence_threats = [

        result

        for result in results

        if (
            result["prediction"].upper()
            != "BENIGN"
            and result["confidence"] >= 0.80
        )
    ]

    if len(high_confidence_threats) == 0:

        print(
            "\nNo non-BENIGN flows with "
            "confidence >= 80%."
        )

    else:

        print(
            f"\nHigh-confidence suspicious flows: "
            f"{len(high_confidence_threats)}"
        )

        for result in high_confidence_threats[:20]:

            print(
                f"\nFlow {result['flow_id']:03d} | "
                f"{result['source_ip']}:{result['source_port']} -> "
                f"{result['destination_ip']}:{result['destination_port']} | "
                f"{result['protocol']} | "
                f"{result['prediction']} | "
                f"{result['confidence_percent']:.2f}%"
            )

    # ========================================================
    # COMPLETION
    # ========================================================

    print("\n" + "=" * 70)
    print("          LIVE FLOW PREDICTION COMPLETED")
    print("=" * 70)


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":

    main()
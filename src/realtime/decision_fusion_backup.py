import json
from pathlib import Path


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

ML_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_predictions.json"
)

BEHAVIOR_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "behavioral_detection.json"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "final_threat_verdict.json"
)


# ============================================================
# LOAD JSON
# ============================================================

def load_json(file_path):

    if not file_path.exists():

        print("\nERROR: File not found:")
        print(file_path)

        return None

    with open(file_path, "r") as file:
        return json.load(file)


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)
    print("             AI CYBER THREAT DETECTION")
    print("                  DECISION FUSION")
    print("=" * 70)

    # --------------------------------------------------------
    # LOAD ML RESULTS
    # --------------------------------------------------------

    print("\nLoading Random Forest predictions...")

    ml_data = load_json(ML_FILE)

    if ml_data is None:
        return

    # --------------------------------------------------------
    # LOAD BEHAVIOR RESULTS
    # --------------------------------------------------------

    print("Loading behavioral detection results...")

    behavior_data = load_json(BEHAVIOR_FILE)

    if behavior_data is None:
        return

    print("[OK] ML predictions loaded")
    print("[OK] Behavioral results loaded")

    # --------------------------------------------------------
    # CREATE BEHAVIOR LOOKUP
    # --------------------------------------------------------

    behavior_lookup = {}

    for result in behavior_data:

        source_ip = result.get("source_ip")

        if source_ip:
            behavior_lookup[source_ip] = result

    # --------------------------------------------------------
    # GET ML FLOW RESULTS
    # --------------------------------------------------------

    if isinstance(ml_data, dict):

        predictions = ml_data.get(
            "predictions",
            ml_data.get("results", [])
        )

    else:

        predictions = ml_data

    if not predictions:

        print("\nERROR: No ML predictions found.")
        return

    # --------------------------------------------------------
    # FUSION
    # --------------------------------------------------------

    final_results = []

    for prediction in predictions:

        source_ip = prediction.get(
            "source_ip",
            prediction.get("source")
        )

        destination_ip = prediction.get(
            "destination_ip",
            prediction.get("destination")
        )

        ml_prediction = prediction.get(
            "prediction",
            prediction.get("predicted_class", "UNKNOWN")
        )

        confidence = prediction.get(
            "confidence",
            prediction.get("prediction_confidence", 0)
        )
        if confidence <= 1:
           confidence *= 100
        behavior = behavior_lookup.get(
            source_ip,
            {}
        )

        behavior_classification = behavior.get(
            "classification",
            "BENIGN"
        )

        behavior_score = behavior.get(
            "behavior_score",
            0
        )

        reasons = behavior.get(
            "reasons",
            []
        )

        # ----------------------------------------------------
        # DECISION FUSION RULES
        # ----------------------------------------------------

        if behavior_classification == "PORTSCAN":

            final_decision = "PortScan"
            detection_method = "BEHAVIORAL + ML"
            risk = "CRITICAL"

        elif ml_prediction != "BENIGN":

            final_decision = ml_prediction
            detection_method = "MACHINE LEARNING"
            risk = "HIGH"

        elif behavior_classification == "SUSPICIOUS":

            final_decision = "SUSPICIOUS"
            detection_method = "BEHAVIORAL"
            risk = "HIGH"

        else:

            final_decision = "BENIGN"
            detection_method = "NONE"
            risk = "LOW"

        final_results.append(
            {
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "ml_prediction": ml_prediction,
                "ml_confidence": confidence,
                "behavior_classification":
                    behavior_classification,
                "behavior_score":
                    behavior_score,
                "final_decision":
                    final_decision,
                "detection_method":
                    detection_method,
                "risk":
                    risk,
                "evidence":
                    reasons
            }
        )

    # --------------------------------------------------------
    # SAVE
    # --------------------------------------------------------

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(OUTPUT_FILE, "w") as file:

        json.dump(
            final_results,
            file,
            indent=4
        )

    # --------------------------------------------------------
    # SUMMARY
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print("                  FINAL THREAT VERDICTS")
    print("=" * 70)

    total = len(final_results)

    print("\nTotal flows analyzed:", total)

    counts = {}

    for result in final_results:

        decision = result["final_decision"]

        counts[decision] = (
            counts.get(decision, 0) + 1
        )

    print("\nFinal classifications:")

    for decision, count in counts.items():

        percentage = (
            count / total * 100
        )

        print(
            f"{decision:<30} "
            f"{count:>5} flows "
            f"({percentage:.2f}%)"
        )

    # --------------------------------------------------------
    # SHOW THREATS
    # --------------------------------------------------------

    threats = [
        result
        for result in final_results
        if result["final_decision"] != "BENIGN"
    ]

    print("\n" + "=" * 70)
    print("                    THREAT ALERTS")
    print("=" * 70)

    if not threats:

        print("\nNo threats detected.")

    else:

        for index, result in enumerate(
            threats,
            start=1
        ):

            print(f"\nThreat {index}")

            print(
                "Source          :",
                result["source_ip"]
            )

            print(
                "Destination     :",
                result["destination_ip"]
            )

            print(
                "ML Prediction   :",
                result["ml_prediction"]
            )

            print(
                "ML Confidence   :",
                f"{float(result['ml_confidence']):.2f}%"
            )

            print(
                "Behavior        :",
                result["behavior_classification"]
            )

            print(
                "Behavior Score  :",
                f"{result['behavior_score']}/100"
            )

            print(
                "Final Decision  :",
                result["final_decision"]
            )

            print(
                "Detection Method:",
                result["detection_method"]
            )

            print(
                "Risk            :",
                result["risk"]
            )

            if result["evidence"]:

                print("Evidence:")

                for reason in result["evidence"]:
                    print("  [+]", reason)

    # --------------------------------------------------------
    # SAVE MESSAGE
    # --------------------------------------------------------

    print("\n" + "=" * 70)

    print("Final results saved to:")
    print(OUTPUT_FILE)

    print("=" * 70)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()

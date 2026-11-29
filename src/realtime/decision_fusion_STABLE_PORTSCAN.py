import json
from pathlib import Path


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
    / "portscan_behavioral_results.json"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_final_threat_verdict.json"
)


def load_json(path):

    if not path.exists():
        print("\nERROR: File not found:")
        print(path)
        return None

    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    except Exception as e:
        print("\nERROR reading JSON:")
        print(path)
        print(type(e).__name__)
        print(e)
        return None


def main():

    print("=" * 70)
    print("             AI CYBER THREAT DETECTION")
    print("                 INCIDENT-LEVEL FUSION")
    print("=" * 70)

    # ---------------------------------------------------------
    # ML
    # ---------------------------------------------------------


    print("\nLoading Random Forest predictions...")

    ml_data = load_json(ML_FILE)

    if ml_data is None:
        return

    if isinstance(ml_data, list):
        predictions = ml_data

    elif isinstance(ml_data, dict):
        predictions = (
            ml_data.get("predictions")
            or ml_data.get("results")
            or ml_data.get("flows")
            or []
        )

    else:
        predictions = []

    print("[OK] ML predictions:", len(predictions))

    if not predictions:
        print("ERROR: No ML predictions found.")
        return

    # ---------------------------------------------------------
    # BEHAVIOR
    # ---------------------------------------------------------

    print("\nLoading behavioral detection results...")

    behavior_data = load_json(BEHAVIOR_FILE)

    if behavior_data is None:
        return

    if not isinstance(behavior_data, list):
        print("ERROR: Behavioral results must be a list.")
        return

    print("[OK] Behavioral results:", len(behavior_data))

    # ---------------------------------------------------------
    # BEHAVIOR LOOKUP
    # ---------------------------------------------------------

    behavior_lookup = {}

    for result in behavior_data:

        source_ip = result.get("source_ip")

        if source_ip:
            behavior_lookup[source_ip] = result

    # ---------------------------------------------------------
    # FUSION
    # ---------------------------------------------------------

    print("\nPerforming ML + behavioral fusion...")

    flow_results = []

    for prediction in predictions:

        source_ip = prediction.get(
            "source_ip",
            prediction.get("source", "UNKNOWN")
        )

        destination_ip = prediction.get(
            "destination_ip",
            prediction.get("destination", "UNKNOWN")
        )

        source_port = prediction.get(
            "source_port",
            prediction.get("src_port")
        )

        destination_port = prediction.get(
            "destination_port",
            prediction.get("dst_port")
        )

        protocol = prediction.get(
            "protocol",
            "UNKNOWN"
        )

        ml_prediction = prediction.get(
            "prediction",
            prediction.get(
                "predicted_class",
                "UNKNOWN"
            )
        )

        confidence = prediction.get(
            "confidence",
            prediction.get(
                "prediction_confidence",
                0
            )
        )

        try:
            confidence = float(confidence)

        except Exception:
            confidence = 0.0

        if confidence <= 1:
            confidence *= 100

        # -----------------------------------------------------
        # BEHAVIOR
        # -----------------------------------------------------

        behavior = behavior_lookup.get(
            source_ip,
            {}
        )

        behavior_prediction = behavior.get(
            "behavior_prediction",
            "BENIGN"
        )

        behavior_score = behavior.get(
            "behavior_score",
            0
        )

        flow_count = behavior.get(
            "flow_count",
            0
        )

        unique_ports = behavior.get(
            "unique_destination_ports",
            0
        )

        sequential_ratio = behavior.get(
            "sequential_port_ratio",
            0
        )

        port_entropy = behavior.get(
            "port_entropy",
            0
        )

        # -----------------------------------------------------
        # DECISION FUSION
        # -----------------------------------------------------

        if behavior_prediction.upper() == "PORTSCAN":

            final_decision = "PortScan"

            detection_method = (
                "BEHAVIORAL + MACHINE LEARNING"
            )

            risk = "CRITICAL"

            explanation = (
                "High destination-port diversity and sequential "
                "scanning behavior detected. Behavioral analysis "
                "identified a PortScan even though the flow-level "
                "Random Forest classifier predicted BENIGN."
            )

        elif ml_prediction != "BENIGN":

            final_decision = ml_prediction

            detection_method = "MACHINE LEARNING"

            risk = "HIGH"

            explanation = (
                "Random Forest classified the flow as a "
                "non-benign cyber threat."
            )

        elif behavior_prediction.upper() == "SUSPICIOUS":

            final_decision = "SUSPICIOUS"

            detection_method = "BEHAVIORAL"

            risk = "HIGH"

            explanation = (
                "Behavioral analysis identified suspicious "
                "network activity."
            )

        else:

            final_decision = "BENIGN"

            detection_method = "NONE"

            risk = "LOW"

            explanation = (
                "No significant malicious behavior detected."
            )

        # -----------------------------------------------------
        # RESULT
        # -----------------------------------------------------

        result = {

            "source_ip": source_ip,

            "source_port": source_port,

            "destination_ip": destination_ip,

            "destination_port": destination_port,

            "protocol": protocol,

            "ml_prediction": ml_prediction,

            "ml_confidence": round(
                confidence / 100,
                4
            ),

            "behavior_prediction":
                behavior_prediction,

            "behavior_score":
                behavior_score,

            "flow_count":
                flow_count,

            "unique_destination_ports":
                unique_ports,

            "sequential_port_ratio":
                sequential_ratio,

            "port_entropy":
                port_entropy,

            "final_decision":
                final_decision,

            "detection_method":
                detection_method,

            "risk":
                risk,

            "explanation":
                explanation
        }

        flow_results.append(result)

    # ---------------------------------------------------------
    # SAVE
    # ---------------------------------------------------------

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            flow_results,
            f,
            indent=2
        )

    # ---------------------------------------------------------
    # SUMMARY
    # ---------------------------------------------------------

    print("\n" + "=" * 70)
    print("                  FINAL THREAT SUMMARY")
    print("=" * 70)

    from collections import Counter

    decisions = Counter(
        r["final_decision"]
        for r in flow_results
    )

    risks = Counter(
        r["risk"]
        for r in flow_results
    )

    print(
        "\nFinal classifications:"
    )

    for name, count in decisions.items():

        percentage = (
            count / len(flow_results)
        ) * 100

        print(
            f"{name:30s} "
            f"{count:5d} flows "
            f"({percentage:.2f}%)"
        )

    print("\nRisk levels:")

    for name, count in risks.items():

        print(
            f"{name:30s} "
            f"{count:5d} flows"
        )

    print("\nFirst 5 fused results:")

    for i, result in enumerate(
        flow_results[:5],
        1
    ):

        print(
            f"\nFlow {i}"
        )

        print(
            f"  {result['source_ip']}:{result['source_port']} "
            f"-> "
            f"{result['destination_ip']}:{result['destination_port']}"
        )

        print(
            f"  ML         : "
            f"{result['ml_prediction']} "
            f"({result['ml_confidence']:.0%})"
        )

        print(
            f"  Behavioral : "
            f"{result['behavior_prediction']} "
            f"(score={result['behavior_score']})"
        )

        print(
            f"  FINAL      : "
            f"{result['final_decision']}"
        )

        print(
            f"  RISK       : "
            f"{result['risk']}"
        )

    print("\nSaved to:")
    print(OUTPUT_FILE)

    print("\n" + "=" * 70)
    print("              INCIDENT FUSION COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()


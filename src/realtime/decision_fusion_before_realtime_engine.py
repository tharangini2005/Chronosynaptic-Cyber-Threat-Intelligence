import json
import subprocess
from pathlib import Path
from collections import defaultdict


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
    / "behavioral_detection_portscan.json"
)

PACKET_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_packet_features.json"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_final_threat_verdict.json"
)


# ============================================================
# JSON LOADER
# ============================================================

def load_json(file_path):

    if not file_path.exists():

        print("\nERROR: File not found:")
        print(file_path)

        return None

    try:

        with open(file_path, "r") as file:
            return json.load(file)

    except Exception as error:

        print("\nERROR reading JSON:")
        print(file_path)
        print(type(error).__name__)
        print(error)

        return None


# ============================================================
# NORMALIZE ML DATA
# ============================================================

def get_predictions(ml_data):

    if isinstance(ml_data, list):
        return ml_data

    if isinstance(ml_data, dict):

        if isinstance(ml_data.get("predictions"), list):
            return ml_data["predictions"]

        if isinstance(ml_data.get("results"), list):
            return ml_data["results"]

        if isinstance(ml_data.get("flows"), list):
            return ml_data["flows"]

    return []


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)
    print("             AI CYBER THREAT DETECTION")
    print("               INCIDENT-LEVEL FUSION")
    print("=" * 70)

    # ========================================================
    # LOAD ML RESULTS
    # ========================================================

    print("\nLoading Random Forest predictions...")

    ml_data = load_json(ML_FILE)

    if ml_data is None:
        return

    predictions = get_predictions(ml_data)

    if not predictions:

        print("\nERROR: No ML predictions found.")
        return

    print("[OK] ML predictions:", len(predictions))

    # ========================================================
    # LOAD BEHAVIOR RESULTS
    # ========================================================

    print("\nLoading behavioral detection results...")

    behavior_data = load_json(BEHAVIOR_FILE)

    if behavior_data is None:
        return

    if not isinstance(behavior_data, list):

        print("\nERROR: Behavioral results must be a list.")
        return

    print("[OK] Behavioral results:", len(behavior_data))

    # ========================================================
    # LOAD PACKET FEATURES
    # ========================================================

    print("\nLoading packet flow features...")

    packet_data = load_json(PACKET_FILE)

    if packet_data is None:
        return

    if not isinstance(packet_data, list):

        print("\nERROR: Packet features must be a list.")
        return

    print("[OK] Packet feature records:", len(packet_data))

    # ========================================================
    # CREATE BEHAVIOR LOOKUP
    # ========================================================

    behavior_lookup = {}

    for result in behavior_data:

        source_ip = result.get("source_ip")

        if source_ip:

            behavior_lookup[source_ip] = result

    # ========================================================
    # CREATE PACKET LOOKUP
    # ========================================================

    packet_lookup = defaultdict(list)

    for record in packet_data:

        source_ip = record.get("source_ip")
        destination_ip = record.get("destination_ip")

        key = (
            source_ip,
            destination_ip
        )

        packet_lookup[key].append(record)

    # ========================================================
    # FLOW-LEVEL FUSION
    # ========================================================

    print("\nPerforming ML + behavioral fusion...")

    flow_results = []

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

        # ----------------------------------------------------
        # NORMALIZE CONFIDENCE
        # ----------------------------------------------------

        try:

            confidence = float(confidence)

        except:

            confidence = 0.0

        if confidence <= 1:

            confidence *= 100

        # ----------------------------------------------------
        # BEHAVIOR RESULT
        # ----------------------------------------------------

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
        # FUSION DECISION
        # ----------------------------------------------------

        if behavior_classification == "PORTSCAN":

            final_decision = "PortScan"

            detection_method = (
                "BEHAVIORAL + ML"
            )

            risk = "CRITICAL"

        elif ml_prediction != "BENIGN":

            final_decision = ml_prediction

            detection_method = (
                "MACHINE LEARNING"
            )

            risk = "HIGH"

        elif behavior_classification == "SUSPICIOUS":

            final_decision = "SUSPICIOUS"

            detection_method = (
                "BEHAVIORAL"
            )

            risk = "HIGH"

        else:

            final_decision = "BENIGN"

            detection_method = "NONE"

            risk = "LOW"

        flow_results.append(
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

    # ========================================================
    # INCIDENT CORRELATION
    # ========================================================

    print("\nCorrelating related flows into incidents...")

    incidents = defaultdict(list)

    for result in flow_results:

        # ----------------------------------------------------
        # PORTSCAN CORRELATION
        # Group all scan activity from the same source
        # into one incident, even when targets differ.
        # ----------------------------------------------------

        if result["final_decision"] == "PortScan":

            key = (
                result["source_ip"],
                "PORTSCAN"
            )

        else:

            key = (
                result["source_ip"],
                result["destination_ip"],
                result["final_decision"]
            )

        incidents[key].append(result)

    # ========================================================
    # BUILD INCIDENT RESULTS
    # ========================================================

    incident_results = []

    incident_number = 1

    for key, flows in incidents.items():

        source_ip = key[0]

        if len(key) == 2 and key[1] == "PORTSCAN":

            destination_ip = "MULTIPLE"
            final_decision = "PortScan"

        else:

            destination_ip = key[1]
            final_decision = key[2]

        # ----------------------------------------------------
        # BASIC VALUES
        # ----------------------------------------------------

        total_flows = len(flows)

        confidence_values = [
            float(flow["ml_confidence"])
            for flow in flows
        ]

        if confidence_values:

            average_confidence = (
                sum(confidence_values)
                / len(confidence_values)
            )

            maximum_confidence = max(
                confidence_values
            )

        else:

            average_confidence = 0.0
            maximum_confidence = 0.0

        # ----------------------------------------------------
        # PACKET DATA FOR THIS INCIDENT
        # ----------------------------------------------------

        # ----------------------------------------------------
        # PACKET DATA FOR THIS INCIDENT
        # ----------------------------------------------------
        #
        # Normal incident:
        #   use exact source + destination
        #
        # PortScan incident:
        #   collect ALL packet records from the source because
        #   a scanner can contact multiple destination IPs.
        # ----------------------------------------------------

        if final_decision == "PortScan":

            records = []

            for (packet_source, packet_destination), packet_records                     in packet_lookup.items():

                if packet_source == source_ip:

                    records.extend(packet_records)

        else:

            records = packet_lookup.get(
                (
                    source_ip,
                    destination_ip
                ),
                []
            )

        # ----------------------------------------------------
        # PORT ANALYSIS
        # ----------------------------------------------------

        destination_ports = set()

        tcp_flows = 0

        zero_response_flows = 0

        for record in records:

            protocol = str(
                record.get(
                    "protocol",
                    ""
                )
            ).lower()

            destination_port = record.get(
                "destination_port"
            )

            if destination_port is not None:

                try:

                    destination_ports.add(
                        int(destination_port)
                    )

                except:

                    pass

            if protocol == "tcp":

                tcp_flows += 1

                backward_packets = record.get(
                    "total_backward_packets",
                    0
                )

                try:

                    backward_packets = int(
                        backward_packets
                    )

                except:

                    backward_packets = 0

                if backward_packets == 0:

                    zero_response_flows += 1

        # ----------------------------------------------------
        # ZERO RESPONSE RATIO
        # ----------------------------------------------------

        if tcp_flows > 0:

            zero_response_ratio = (
                zero_response_flows
                / tcp_flows
                * 100
            )

        else:

            zero_response_ratio = 0.0

        # ----------------------------------------------------
        # BEHAVIOR INFORMATION
        # ----------------------------------------------------

        behavior = behavior_lookup.get(
            source_ip,
            {}
        )

        behavior_score = behavior.get(
            "behavior_score",
            0
        )

        behavior_classification = behavior.get(
            "classification",
            "BENIGN"
        )

        evidence = behavior.get(
            "reasons",
            []
        )

        risk = "LOW"

        detection_method = "NONE"

        if final_decision == "PortScan":

            risk = "CRITICAL"

            detection_method = (
                "BEHAVIORAL + ML"
            )

        elif final_decision != "BENIGN":

            risk = "HIGH"

            detection_method = (
                "MACHINE LEARNING"
            )

        # ----------------------------------------------------
        # INCIDENT OBJECT
        # ----------------------------------------------------

        incident = {

            "incident_id":
                f"INC-{incident_number:04d}",

            "attack_type":
                final_decision,

            "risk":
                risk,

            "source_ip":
                source_ip,

            "destination_ip":
                destination_ip,

            "total_flows":
                total_flows,

            "tcp_flows":
                tcp_flows,

            "unique_destination_ports":
                len(destination_ports),

            "destination_ports":
                sorted(destination_ports),

            "zero_response_flows":
                zero_response_flows,

            "zero_response_ratio":
                round(
                    zero_response_ratio,
                    2
                ),

            "ml_prediction":
                flows[0]["ml_prediction"],

            "average_ml_confidence":
                round(
                    average_confidence,
                    2
                ),

            "maximum_ml_confidence":
                round(
                    maximum_confidence,
                    2
                ),

            "behavior_classification":
                behavior_classification,

            "behavior_score":
                behavior_score,

            "detection_method":
                detection_method,

            "evidence":
                evidence,

            "correlated_flows":
                flows
        }

        incident_results.append(
            incident
        )

        incident_number += 1

    # ========================================================
    # SAVE FINAL RESULTS
    # ========================================================

    output_data = {

        "total_flows_analyzed":
            len(flow_results),

        "total_incidents":
            len(incident_results),

        "incidents":
            incident_results
    }

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        OUTPUT_FILE,
        "w"
    ) as file:

        json.dump(
            output_data,
            file,
            indent=4
        )

    # ========================================================
    # ATTACK-CHAIN RECONSTRUCTION
    # ========================================================

    print("\n" + "=" * 70)
    print("          ATTACK-CHAIN RECONSTRUCTION")
    print("=" * 70)

    attack_chain_script = (
        PROJECT_ROOT
        / "src"
        / "realtime"
        / "attack_chain_reconstructor.py"
    )

    if attack_chain_script.exists():

        try:

            subprocess.run(
                [
                    "python3",
                    str(attack_chain_script)
                ],
                check=True
            )

            print(
                "\n[OK] Attack-chain reconstruction completed."
            )

        except subprocess.CalledProcessError as error:

            print(
                "\n[WARNING] Attack-chain reconstruction failed."
            )

            print(
                "Return code:",
                error.returncode
            )

    else:

        print(
            "\n[WARNING] Attack-chain reconstructor not found:"
        )

        print(attack_chain_script)

    # ========================================================
    # SUMMARY
    # ========================================================

    print("\n" + "=" * 70)
    print("                 INCIDENT SUMMARY")
    print("=" * 70)

    print(
        "\nTotal flows analyzed :",
        len(flow_results)
    )

    print(
        "Total incidents      :",
        len(incident_results)
    )

    # ========================================================
    # SHOW INCIDENTS
    # ========================================================

    for incident in incident_results:

        print("\n" + "-" * 70)

        print(
            "Incident ID          :",
            incident["incident_id"]
        )

        print(
            "Attack Type          :",
            incident["attack_type"]
        )

        print(
            "Risk                 :",
            incident["risk"]
        )

        print(
            "Source IP            :",
            incident["source_ip"]
        )

        print(
            "Destination IP       :",
            incident["destination_ip"]
        )

        print(
            "Total flows          :",
            incident["total_flows"]
        )

        print(
            "TCP flows            :",
            incident["tcp_flows"]
        )

        print(
            "Unique ports         :",
            incident[
                "unique_destination_ports"
            ]
        )

        print(
            "Zero-response flows  :",
            incident[
                "zero_response_flows"
            ]
        )

        print(
            "Zero-response ratio  :",
            f"{incident['zero_response_ratio']:.2f}%"
        )

        print(
            "ML prediction        :",
            incident["ml_prediction"]
        )

        print(
            "Average ML confidence:",
            f"{incident['average_ml_confidence']:.2f}%"
        )

        print(
            "Behavior             :",
            incident["behavior_classification"]
        )

        print(
            "Behavior score       :",
            f"{incident['behavior_score']}/100"
        )

        print(
            "Detection method     :",
            incident["detection_method"]
        )

        if incident["destination_ports"]:

            ports = incident[
                "destination_ports"
            ]

            if len(ports) > 20:

                display_ports = (
                    ports[:20]
                )

                print(
                    "Scanned ports        :",
                    display_ports,
                    "..."
                )

            else:

                print(
                    "Scanned ports        :",
                    ports
                )

        if incident["evidence"]:

            print("\nEvidence:")

            for reason in incident["evidence"]:

                print(
                    "  [+]",
                    reason
                )

    # ========================================================
    # FINAL MESSAGE
    # ========================================================

    print("\n" + "=" * 70)

    print(
        "Final incident results saved to:"
    )

    print(OUTPUT_FILE)

    print("=" * 70)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()

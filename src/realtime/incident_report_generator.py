import json
from pathlib import Path
from collections import defaultdict


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

VERDICT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_final_threat_verdict.json"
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
    / "security_incidents.json"
)


# ============================================================
# LOAD JSON
# ============================================================

def load_json(file_path):

    if not file_path.exists():

        print("\nERROR: File not found:")
        print(file_path)

        return None

    try:

        with open(
            file_path,
            "r",
            encoding="utf-8"
        ) as file:

            return json.load(file)

    except Exception as error:

        print("\nERROR reading JSON:")
        print(file_path)
        print(type(error).__name__)
        print(error)

        return None


# ============================================================
# GENERATE INCIDENT ID
# ============================================================

def generate_incident_id(index, attack_type):

    attack_name = (
        str(attack_type)
        .upper()
        .replace(" ", "-")
    )

    return (
        f"INC-{attack_name}-{index:03d}"
    )


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)
    print("          SECURITY INCIDENT REPORT GENERATOR")
    print("=" * 70)

    # --------------------------------------------------------
    # LOAD FINAL VERDICTS
    # --------------------------------------------------------

    print("\nLoading final threat verdicts...")

    verdicts = load_json(
        VERDICT_FILE
    )

    if verdicts is None:
        return

    if not isinstance(verdicts, list):

        print(
            "\nERROR: Verdict file must contain a list."
        )

        return

    print(
        "[OK] Final verdict records:",
        len(verdicts)
    )

    # --------------------------------------------------------
    # LOAD BEHAVIOR RESULTS
    # --------------------------------------------------------

    print(
        "\nLoading behavioral analysis results..."
    )

    behavior_results = load_json(
        BEHAVIOR_FILE
    )

    if behavior_results is None:
        return

    print(
        "[OK] Behavioral records:",
        len(behavior_results)
    )

    # --------------------------------------------------------
    # CREATE BEHAVIOR LOOKUP
    # --------------------------------------------------------

    behavior_lookup = {}

    for result in behavior_results:

        source_ip = result.get(
            "source_ip"
        )

        if source_ip:

            behavior_lookup[
                source_ip
            ] = result

    # --------------------------------------------------------
    # GROUP FLOWS INTO INCIDENTS
    # --------------------------------------------------------

    print(
        "\nGrouping threat flows into incidents..."
    )

    incident_groups = defaultdict(list)

    for verdict in verdicts:

        final_decision = verdict.get(
            "final_decision",
            "UNKNOWN"
        )

        if final_decision == "BENIGN":
            continue

        source_ip = verdict.get(
            "source_ip",
            "UNKNOWN"
        )

        destination_ip = verdict.get(
            "destination_ip",
            "UNKNOWN"
        )

        key = (
            source_ip,
            destination_ip,
            final_decision
        )

        incident_groups[key].append(
            verdict
        )

    print(
        "[OK] Incidents identified:",
        len(incident_groups)
    )

    # --------------------------------------------------------
    # CREATE INCIDENT REPORTS
    # --------------------------------------------------------

    incidents = []

    for index, (
        key,
        flows
    ) in enumerate(
        incident_groups.items(),
        start=1
    ):

        source_ip = key[0]
        destination_ip = key[1]
        attack_type = key[2]

        behavior = behavior_lookup.get(
            source_ip,
            {}
        )

        # ----------------------------------------------------
        # EXTRACT PORTS
        # ----------------------------------------------------

        ports = []

        for flow in flows:

            port = flow.get(
                "destination_port"
            )

            if port is not None:

                ports.append(
                    int(port)
                )

        unique_ports = sorted(
            list(set(ports))
        )

        # ----------------------------------------------------
        # RISK LEVEL
        # ----------------------------------------------------

        risk_levels = [
            flow.get(
                "risk",
                "UNKNOWN"
            )
            for flow in flows
        ]

        if "CRITICAL" in risk_levels:

            risk = "CRITICAL"

        elif "HIGH" in risk_levels:

            risk = "HIGH"

        elif "MEDIUM" in risk_levels:

            risk = "MEDIUM"

        else:

            risk = "LOW"

        # ----------------------------------------------------
        # ML INFORMATION
        # ----------------------------------------------------

        ml_predictions = defaultdict(int)

        for flow in flows:

            prediction = flow.get(
                "ml_prediction",
                "UNKNOWN"
            )

            ml_predictions[
                prediction
            ] += 1

        # ----------------------------------------------------
        # INCIDENT OBJECT
        # ----------------------------------------------------

        incident = {

            "incident_id":
                generate_incident_id(
                    index,
                    attack_type
                ),

            "attack_type":
                attack_type,

            "risk_level":
                risk,

            "source_ip":
                source_ip,

            "destination_ip":
                destination_ip,

            "total_suspicious_flows":
                len(flows),

            "unique_destination_ports":
                len(unique_ports),

            "destination_ports":
                unique_ports,

            "port_range": {

                "minimum":
                    min(unique_ports)
                    if unique_ports
                    else None,

                "maximum":
                    max(unique_ports)
                    if unique_ports
                    else None
            },

            "behavior_analysis": {

                "behavior_prediction":
                    behavior.get(
                        "behavior_prediction",
                        behavior.get(
                            "classification",
                            "UNKNOWN"
                        )
                    ),

                "behavior_score":
                    behavior.get(
                        "behavior_score",
                        0
                    ),

                "port_diversity":
                    behavior.get(
                        "port_diversity",
                        0
                    ),

                "sequential_port_ratio":
                    behavior.get(
                        "sequential_port_ratio",
                        0
                    ),

                "port_entropy":
                    behavior.get(
                        "port_entropy",
                        0
                    )
            },

            "machine_learning": {

                "predictions":
                    dict(
                        ml_predictions
                    )
            },

            "final_verdict":
                f"{attack_type} ATTACK DETECTED",

            "recommended_action":
                (
                    "Investigate the source host, "
                    "review network activity, and "
                    "apply appropriate containment "
                    "or blocking measures."
                )
        }

        incidents.append(
            incident
        )

    # --------------------------------------------------------
    # SAVE INCIDENT REPORT
    # --------------------------------------------------------

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            incidents,
            file,
            indent=4
        )

    # --------------------------------------------------------
    # DISPLAY RESULTS
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print(
        "                 SECURITY INCIDENT SUMMARY"
    )
    print("=" * 70)

    if not incidents:

        print(
            "\nNo security incidents detected."
        )

    else:

        for incident in incidents:

            print(
                f"\nIncident ID : "
                f"{incident['incident_id']}"
            )

            print(
                f"Attack Type : "
                f"{incident['attack_type']}"
            )

            print(
                f"Risk Level  : "
                f"{incident['risk_level']}"
            )

            print(
                f"Source IP   : "
                f"{incident['source_ip']}"
            )

            print(
                f"Target IP   : "
                f"{incident['destination_ip']}"
            )

            print(
                f"Threat Flows: "
                f"{incident['total_suspicious_flows']}"
            )

            print(
                f"Unique Ports: "
                f"{incident['unique_destination_ports']}"
            )

            print(
                f"Port Range  : "
                f"{incident['port_range']['minimum']}"
                f" - "
                f"{incident['port_range']['maximum']}"
            )

            print(
                f"Behavior Score: "
                f"{incident['behavior_analysis']['behavior_score']}"
            )

            print(
                "\nFINAL VERDICT:"
            )

            print(
                incident[
                    "final_verdict"
                ]
            )

            print(
                "\nRecommended Action:"
            )

            print(
                incident[
                    "recommended_action"
                ]
            )

    print("\nSaved incident report to:")

    print(
        OUTPUT_FILE
    )

    print("\n" + "=" * 70)
    print(
        "      INCIDENT REPORT GENERATION COMPLETED"
    )
    print("=" * 70)


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":

    main()

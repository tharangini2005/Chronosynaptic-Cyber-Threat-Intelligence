import json
from pathlib import Path
from collections import Counter


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

INCIDENT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_final_threat_verdict.json"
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
    / "attack_chain_results.json"
)


# ============================================================
# JSON LOADER
# ============================================================

def load_json(path):

    if not path.exists():
        print("ERROR: File not found:")
        print(path)
        return None

    with open(path, "r") as file:
        return json.load(file)


# ============================================================
# FIND PACKET RECORDS FOR SOURCE
# ============================================================

def get_source_records(packet_data, source_ip):

    records = []

    for record in packet_data:

        if record.get("source_ip") == source_ip:
            records.append(record)

    return records


# ============================================================
# ATTACK CHAIN RECONSTRUCTION
# ============================================================

def reconstruct_attack_chain(incident, packet_records):

    source_ip = incident.get("source_ip")

    destination_ip = incident.get(
        "destination_ip"
    )

    unique_ports = incident.get(
        "unique_destination_ports",
        0
    )

    tcp_flows = incident.get(
        "tcp_flows",
        0
    )

    total_flows = incident.get(
        "total_flows",
        0
    )

    zero_response_flows = incident.get(
        "zero_response_flows",
        0
    )

    zero_response_ratio = incident.get(
        "zero_response_ratio",
        0
    )

    behavior_score = incident.get(
        "behavior_score",
        0
    )

    ml_prediction = incident.get(
        "ml_prediction",
        "UNKNOWN"
    )

    ml_confidence = incident.get(
        "average_ml_confidence",
        0
    )


    # ========================================================
    # PORT INFORMATION
    # ========================================================

    ports = set()
    destinations = set()
    protocols = Counter()

    for record in packet_records:

        destination = record.get(
            "destination_ip"
        )

        port = record.get(
            "destination_port"
        )

        protocol = str(
            record.get(
                "protocol",
                "unknown"
            )
        ).lower()

        if destination:
            destinations.add(destination)

        if port is not None:
            try:
                ports.add(int(port))
            except:
                pass

        protocols[protocol] += 1


    # ========================================================
    # ATTACK STAGES
    # ========================================================

    stages = []


    # --------------------------------------------------------
    # STAGE 1 — RECONNAISSANCE
    # --------------------------------------------------------

    if total_flows > 0:

        stages.append(
            {
                "stage": 1,
                "name": "Reconnaissance",
                "status": "DETECTED",
                "description":
                    "Source generated network activity "
                    "against a target environment.",
                "evidence": [
                    f"Total flows: {total_flows}",
                    f"Source IP: {source_ip}"
                ]
            }
        )


    # --------------------------------------------------------
    # STAGE 2 — PORT DISCOVERY
    # --------------------------------------------------------

    if unique_ports >= 10:

        stages.append(
            {
                "stage": 2,
                "name": "Port Discovery",
                "status": "DETECTED",
                "description":
                    "The source contacted a large number "
                    "of destination ports.",
                "evidence": [
                    f"Unique destination ports: {unique_ports}",
                    f"Observed ports: {len(ports)}"
                ]
            }
        )


    # --------------------------------------------------------
    # STAGE 3 — CONNECTION ATTEMPTS
    # --------------------------------------------------------

    if tcp_flows > 0:

        stages.append(
            {
                "stage": 3,
                "name": "Connection Attempts",
                "status": "DETECTED",
                "description":
                    "Multiple TCP connection attempts "
                    "were observed.",
                "evidence": [
                    f"TCP flows: {tcp_flows}",
                    f"Total flows: {total_flows}"
                ]
            }
        )


    # --------------------------------------------------------
    # STAGE 4 — RESPONSE ANALYSIS
    # --------------------------------------------------------

    if zero_response_ratio >= 80:

        stages.append(
            {
                "stage": 4,
                "name": "Unsuccessful Connection Pattern",
                "status": "DETECTED",
                "description":
                    "A high proportion of connection attempts "
                    "received no backward response.",
                "evidence": [
                    f"Zero-response flows: {zero_response_flows}",
                    f"Zero-response ratio: "
                    f"{zero_response_ratio:.2f}%"
                ]
            }
        )


    # --------------------------------------------------------
    # STAGE 5 — BEHAVIORAL CONFIRMATION
    # --------------------------------------------------------

    if behavior_score >= 80:

        stages.append(
            {
                "stage": 5,
                "name": "Behavioral Confirmation",
                "status": "DETECTED",
                "description":
                    "Behavioral analysis strongly indicates "
                    "port-scanning activity.",
                "evidence": [
                    f"Behavior score: {behavior_score}/100",
                    "Behavior classification: PORTSCAN"
                ]
            }
        )


    # ========================================================
    # FINAL VERDICT
    # ========================================================

    if behavior_score >= 80 and unique_ports >= 10:

        final_verdict = "CONFIRMED_PORTSCAN"

    elif behavior_score >= 50:

        final_verdict = "SUSPICIOUS_ACTIVITY"

    else:

        final_verdict = "INSUFFICIENT_EVIDENCE"


    # ========================================================
    # CONFIDENCE
    # ========================================================

    chain_confidence = min(
        100,
        (
            behavior_score * 0.50
            + min(unique_ports, 100) * 0.25
            + zero_response_ratio * 0.15
            + min(tcp_flows / max(total_flows, 1), 1)
              * 100 * 0.10
        )
    )


    # ========================================================
    # RESULT
    # ========================================================

    return {

        "incident_id":
            incident.get("incident_id"),

        "attack_type":
            incident.get("attack_type"),

        "risk":
            incident.get("risk"),

        "source_ip":
            source_ip,

        "destination_ip":
            destination_ip,

        "attack_chain": stages,

        "chain_length":
            len(stages),

        "final_verdict":
            final_verdict,

        "chain_confidence":
            round(chain_confidence, 2),

        "supporting_statistics": {

            "total_flows":
                total_flows,

            "tcp_flows":
                tcp_flows,

            "unique_destination_ports":
                unique_ports,

            "observed_ports":
                sorted(ports),

            "destination_count":
                len(destinations),

            "zero_response_flows":
                zero_response_flows,

            "zero_response_ratio":
                zero_response_ratio,

            "behavior_score":
                behavior_score,

            "ml_prediction":
                ml_prediction,

            "ml_confidence":
                ml_confidence,

            "protocol_distribution":
                dict(protocols)
        },

        "evidence":
            incident.get("evidence", [])
    }


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)
    print("          AI CYBER THREAT DETECTION")
    print("             ATTACK-CHAIN RECONSTRUCTION")
    print("=" * 70)


    print("\nLoading incident results...")

    incident_data = load_json(
        INCIDENT_FILE
    )

    if not incident_data:
        return


    print("[OK] Incident data loaded")


    print("\nLoading packet features...")

    packet_data = load_json(
        PACKET_FILE
    )

    if not packet_data:
        return


    print(
        f"[OK] Packet records: {len(packet_data)}"
    )


    results = []


    for incident in incident_data.get(
        "incidents",
        []
    ):

        if incident.get(
            "attack_type"
        ) != "PortScan":

            continue


        source_ip = incident.get(
            "source_ip"
        )


        source_records = get_source_records(
            packet_data,
            source_ip
        )


        result = reconstruct_attack_chain(
            incident,
            source_records
        )


        results.append(result)


    # ========================================================
    # SAVE RESULTS
    # ========================================================

    output = {

        "total_incidents_analyzed":
            len(results),

        "attack_chain_results":
            results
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
            output,
            file,
            indent=4
        )


    # ========================================================
    # DISPLAY
    # ========================================================

    print("\n" + "=" * 70)
    print("             ATTACK-CHAIN SUMMARY")
    print("=" * 70)


    for result in results:

        print(
            f"\nIncident : "
            f"{result['incident_id']}"
        )

        print(
            f"Verdict  : "
            f"{result['final_verdict']}"
        )

        print(
            f"Confidence: "
            f"{result['chain_confidence']}%"
        )

        print(
            f"Stages   : "
            f"{result['chain_length']}"
        )


        for stage in result[
            "attack_chain"
        ]:

            print(
                f"  [{stage['stage']}] "
                f"{stage['name']}"
            )


    print("\n" + "=" * 70)

    print(
        "Attack-chain results saved to:"
    )

    print(
        OUTPUT_FILE
    )

    print("=" * 70)


if __name__ == "__main__":
    main()

import json
from pathlib import Path
from collections import defaultdict


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "portscan_packet_features.json"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "live_zeek"
    / "behavioral_detection.json"
)


# ============================================================
# DETECTION THRESHOLDS
# ============================================================

MIN_UNIQUE_PORTS = 20
MIN_TCP_FLOWS = 20
MIN_ZERO_RESPONSE_RATIO = 0.80


# ============================================================
# LOAD FLOW DATA
# ============================================================

def load_flows():

    if not INPUT_FILE.exists():

        print("\nERROR: Input file not found:")
        print(INPUT_FILE)

        return []

    with open(INPUT_FILE, "r") as file:
        return json.load(file)


# ============================================================
# ANALYZE SOURCE BEHAVIOR
# ============================================================

def analyze_source(source_ip, flows):

    tcp_flows = [
        flow
        for flow in flows
        if flow.get("protocol") == "tcp"
    ]

    unique_ports = set(
        flow.get("destination_port")
        for flow in tcp_flows
        if flow.get("destination_port") is not None
    )

    destination_ips = set(
        flow.get("destination_ip")
        for flow in tcp_flows
        if flow.get("destination_ip") is not None
    )

    zero_backward_flows = sum(
        1
        for flow in tcp_flows
        if flow.get("total_backward_packets", 0) == 0
    )

    tcp_count = len(tcp_flows)

    if tcp_count > 0:
        zero_response_ratio = (
            zero_backward_flows / tcp_count
        )
    else:
        zero_response_ratio = 0.0

    # --------------------------------------------------------
    # BEHAVIORAL SCORE
    # --------------------------------------------------------

    score = 0

    reasons = []

    # High destination-port diversity
    if len(unique_ports) >= MIN_UNIQUE_PORTS:

        score += 40

        reasons.append(
            f"High destination-port diversity "
            f"({len(unique_ports)} unique ports)"
        )

    # Large number of TCP connections
    if tcp_count >= MIN_TCP_FLOWS:

        score += 20

        reasons.append(
            f"Large number of TCP connections "
            f"({tcp_count})"
        )

    # High no-response ratio
    if zero_response_ratio >= MIN_ZERO_RESPONSE_RATIO:

        score += 25

        reasons.append(
            f"High zero-response ratio "
            f"({zero_response_ratio:.2%})"
        )

    # Concentrated targeting
    if len(destination_ips) == 1 and tcp_count >= MIN_TCP_FLOWS:

        score += 15

        reasons.append(
            f"Single target concentration "
            f"({next(iter(destination_ips))})"
        )

    # --------------------------------------------------------
    # FINAL BEHAVIOR CLASSIFICATION
    # --------------------------------------------------------

    if score >= 70:

        classification = "PORTSCAN"
        risk = "CRITICAL"

    elif score >= 40:

        classification = "SUSPICIOUS"
        risk = "HIGH"

    else:

        classification = "BENIGN"
        risk = "LOW"

    return {
        "source_ip": source_ip,
        "tcp_flows": tcp_count,
        "unique_destination_ports": len(unique_ports),
        "destination_ports": sorted(unique_ports),
        "destination_ips": sorted(destination_ips),
        "zero_backward_flows": zero_backward_flows,
        "zero_response_ratio": round(
            zero_response_ratio,
            4
        ),
        "behavior_score": score,
        "classification": classification,
        "risk": risk,
        "reasons": reasons
    }


# ============================================================
# MAIN DETECTOR
# ============================================================

def main():

    print("=" * 70)
    print("          BEHAVIORAL CYBER THREAT DETECTOR")
    print("                 PORTSCAN ANALYSIS")
    print("=" * 70)

    print("\nLoading flow features...")
    print(INPUT_FILE)

    flows = load_flows()

    if not flows:
        return

    print(f"\nTotal flows loaded: {len(flows)}")

    # --------------------------------------------------------
    # GROUP FLOWS BY SOURCE IP
    # --------------------------------------------------------

    source_groups = defaultdict(list)

    for flow in flows:

        source_ip = flow.get("source_ip")

        if source_ip:
            source_groups[source_ip].append(flow)

    print(
        f"Unique source IPs: {len(source_groups)}"
    )

    # --------------------------------------------------------
    # ANALYZE EACH SOURCE
    # --------------------------------------------------------

    results = []

    for source_ip, source_flows in source_groups.items():

        result = analyze_source(
            source_ip,
            source_flows
        )

        results.append(result)

    # --------------------------------------------------------
    # SAVE RESULTS
    # --------------------------------------------------------

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(OUTPUT_FILE, "w") as file:

        json.dump(
            results,
            file,
            indent=4
        )

    # --------------------------------------------------------
    # DISPLAY RESULTS
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print("             BEHAVIORAL DETECTION RESULTS")
    print("=" * 70)

    for result in results:

        print("\nSource IP                :",
              result["source_ip"])

        print("TCP flows                :",
              result["tcp_flows"])

        print("Unique destination ports :",
              result["unique_destination_ports"])

        print("Destination IPs          :",
              ", ".join(result["destination_ips"]))

        print("Zero-response TCP flows  :",
              result["zero_backward_flows"])

        print("Zero-response ratio      :",
              f"{result['zero_response_ratio']:.2%}")

        print("Behavior score           :",
              f"{result['behavior_score']}/100")

        print("Classification            :",
              result["classification"])

        print("Risk                     :",
              result["risk"])

        print("\nReasons:")

        for reason in result["reasons"]:

            print("  [+]", reason)

    print("\n" + "=" * 70)

    print("Saved behavioral results to:")
    print(OUTPUT_FILE)

    print("=" * 70)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()

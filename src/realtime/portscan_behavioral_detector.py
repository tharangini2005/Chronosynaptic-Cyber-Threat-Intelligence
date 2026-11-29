import json
import math
from collections import defaultdict
from pathlib import Path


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
    / "portscan_behavioral_results.json"
)


# ------------------------------------------------------------
# Detection thresholds
# ------------------------------------------------------------

MIN_FLOWS = 10
HIGH_PORT_DIVERSITY = 0.50
HIGH_SCAN_SCORE = 0.70


def load_records():

    with open(
        INPUT_FILE,
        "r",
        encoding="utf-8"
    ) as f:

        return json.load(f)


def sequential_port_ratio(ports):

    if len(ports) < 2:
        return 0.0

    ports = sorted(set(ports))

    consecutive = 0

    for a, b in zip(ports, ports[1:]):

        if b - a == 1:
            consecutive += 1

    return consecutive / (len(ports) - 1)


def calculate_entropy(values):

    if not values:
        return 0.0

    counts = defaultdict(int)

    for value in values:
        counts[value] += 1

    total = len(values)

    entropy = 0.0

    for count in counts.values():

        p = count / total

        entropy -= p * math.log2(p)

    return entropy


def analyze_source(source_ip, flows):

    destination_ips = {
        r["destination_ip"]
        for r in flows
    }

    destination_ports = {
        int(r["destination_port"])
        for r in flows
    }

    protocols = {
        r["protocol"]
        for r in flows
    }

    flow_count = len(flows)

    unique_ports = len(destination_ports)

    unique_destinations = len(destination_ips)

    port_diversity = (
        unique_ports / flow_count
        if flow_count
        else 0.0
    )

    seq_ratio = sequential_port_ratio(
        list(destination_ports)
    )

    port_entropy = calculate_entropy(
        [
            r["destination_port"]
            for r in flows
        ]
    )

    # --------------------------------------------------------
    # Behavioral score
    # --------------------------------------------------------

    score = 0.0

    # Large number of connections
    if flow_count >= MIN_FLOWS:
        score += 0.20

    # Many unique destination ports
    if port_diversity >= HIGH_PORT_DIVERSITY:
        score += 0.30

    # Strong sequential scanning pattern
    if seq_ratio >= 0.70:
        score += 0.25

    # Concentrated against one destination
    if unique_destinations == 1:
        score += 0.15

    # TCP scanning
    if "tcp" in protocols:
        score += 0.10

    score = min(score, 1.0)

    if (
        score >= HIGH_SCAN_SCORE
        and unique_ports >= MIN_FLOWS
    ):
        prediction = "PortScan"
    else:
        prediction = "BENIGN"

    return {
        "source_ip": source_ip,
        "flow_count": flow_count,
        "unique_destination_ips": unique_destinations,
        "unique_destination_ports": unique_ports,
        "port_diversity": round(
            port_diversity,
            4
        ),
        "sequential_port_ratio": round(
            seq_ratio,
            4
        ),
        "port_entropy": round(
            port_entropy,
            4
        ),
        "protocols": sorted(protocols),
        "minimum_port": min(destination_ports)
            if destination_ports else None,
        "maximum_port": max(destination_ports)
            if destination_ports else None,
        "behavior_score": round(
            score,
            4
        ),
        "behavior_prediction": prediction
    }


def main():

    print("=" * 70)
    print("          PORTSCAN BEHAVIORAL DETECTOR")
    print("=" * 70)

    if not INPUT_FILE.exists():

        print("\nERROR: Input file not found:")
        print(INPUT_FILE)
        return

    records = load_records()

    print("\nPacket/flow records:", len(records))

    grouped = defaultdict(list)

    for record in records:

        grouped[
            record["source_ip"]
        ].append(record)

    print(
        "Unique source IPs:",
        len(grouped)
    )

    results = []

    for source_ip, flows in grouped.items():

        result = analyze_source(
            source_ip,
            flows
        )

        results.append(result)

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            results,
            f,
            indent=2
        )

    print("\n" + "=" * 70)
    print("BEHAVIORAL ANALYSIS RESULTS")
    print("=" * 70)

    for result in results:

        print(
            f"\nSource IP              : "
            f"{result['source_ip']}"
        )

        print(
            f"Flow count             : "
            f"{result['flow_count']}"
        )

        print(
            f"Unique destination IPs : "
            f"{result['unique_destination_ips']}"
        )

        print(
            f"Unique destination ports: "
            f"{result['unique_destination_ports']}"
        )

        print(
            f"Port diversity         : "
            f"{result['port_diversity']:.2f}"
        )

        print(
            f"Sequential port ratio  : "
            f"{result['sequential_port_ratio']:.2f}"
        )

        print(
            f"Port entropy           : "
            f"{result['port_entropy']:.2f}"
        )

        print(
            f"Behavior score         : "
            f"{result['behavior_score']:.2f}"
        )

        print(
            f"Behavior prediction    : "
            f"{result['behavior_prediction']}"
        )

    print("\nSaved to:")
    print(OUTPUT_FILE)

    print("\n" + "=" * 70)
    print("       BEHAVIORAL DETECTION COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()

import json
from pathlib import Path
from collections import defaultdict


PROJECT_ROOT = Path(__file__).resolve().parents[2]

INPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "zeek_test"
    / "security_events.json"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "zeek_test"
    / "flow_features.json"
)


def load_events():

    with open(
        INPUT_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        return json.load(file)


def calculate_features(events):

    flows = defaultdict(list)

    for event in events:

        source = event["source"]
        destination = event["destination"]

        key = (
            source["ip"],
            source["port"],
            destination["ip"],
            destination["port"],
            event["protocol"]
        )

        flows[key].append(event)

    results = []

    for flow_key, flow_events in flows.items():

        source_ip, source_port, destination_ip, destination_port, protocol = flow_key

        timestamps = [
            event["timestamp"]
            for event in flow_events
            if event["timestamp"] is not None
        ]

        source_bytes = [
            event["bytes"]["source"]
            for event in flow_events
            if event["bytes"]["source"] is not None
        ]

        destination_bytes = [
            event["bytes"]["destination"]
            for event in flow_events
            if event["bytes"]["destination"] is not None
        ]

        source_packets = [
            event["packets"]["source"]
            for event in flow_events
            if event["packets"]["source"] is not None
        ]

        destination_packets = [
            event["packets"]["destination"]
            for event in flow_events
            if event["packets"]["destination"] is not None
        ]

        start_time = min(timestamps) if timestamps else None
        end_time = max(timestamps) if timestamps else None

        duration = (
            end_time - start_time
            if start_time is not None and end_time is not None
            else 0
        )

        total_source_bytes = sum(source_bytes)
        total_destination_bytes = sum(destination_bytes)

        total_source_packets = sum(source_packets)
        total_destination_packets = sum(destination_packets)

        total_bytes = (
            total_source_bytes
            + total_destination_bytes
        )

        total_packets = (
            total_source_packets
            + total_destination_packets
        )

        bytes_per_second = (
            total_bytes / duration
            if duration > 0
            else 0
        )

        packets_per_second = (
            total_packets / duration
            if duration > 0
            else 0
        )

        feature_record = {

            "source_ip": source_ip,
            "source_port": source_port,

            "destination_ip": destination_ip,
            "destination_port": destination_port,

            "protocol": protocol,

            "duration": duration,

            "source_bytes": total_source_bytes,
            "destination_bytes": total_destination_bytes,

            "total_bytes": total_bytes,

            "source_packets": total_source_packets,
            "destination_packets": total_destination_packets,

            "total_packets": total_packets,

            "bytes_per_second": bytes_per_second,

            "packets_per_second": packets_per_second,

            "event_count": len(flow_events),

            "connection_states": list(
                set(
                    event["connection_state"]
                    for event in flow_events
                    if event["connection_state"]
                )
            )
        }

        results.append(feature_record)

    return results


def main():

    print("=" * 70)
    print("       REAL-TIME FLOW FEATURE ENGINE")
    print("=" * 70)

    print("\nLoading security events...")

    if not INPUT_FILE.exists():

        print("\nERROR: security_events.json not found.")

        return

    events = load_events()

    print(f"Events loaded: {len(events)}")

    print("\nCalculating flow features...")

    features = calculate_features(events)

    print(f"Flows generated: {len(features)}")

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            features,
            file,
            indent=4
        )

    print("\nSaved to:")
    print(OUTPUT_FILE)

    if features:

        print("\nFirst flow:")

        print(
            json.dumps(
                features[0],
                indent=4
            )
        )

    print("\n" + "=" * 70)
    print("FEATURE ENGINE COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()
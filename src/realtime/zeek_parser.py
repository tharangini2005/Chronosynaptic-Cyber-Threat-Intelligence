import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

CONN_LOG = PROJECT_ROOT / "logs" / "zeek_test" / "conn.log"

OUTPUT_FILE = (
    PROJECT_ROOT
    / "logs"
    / "zeek_test"
    / "security_events.json"
)


def convert_value(value):
    """Convert common Zeek values into Python values."""

    if value in {"-", "(empty)", "(unset)", ""}:
        return None

    if value in {"T", "true"}:
        return True

    if value in {"F", "false"}:
        return False

    try:
        return int(value)
    except ValueError:
        pass

    try:
        return float(value)
    except ValueError:
        pass

    return value


def read_zeek_log(filepath):

    fields = None
    events = []

    with open(
        filepath,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for line in file:

            line = line.rstrip("\n")

            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue

            if line.startswith("#"):
                continue

            if not fields:
                continue

            values = line.split("\t")

            if len(values) != len(fields):
                continue

            event = {}

            for field, value in zip(fields, values):
                event[field] = convert_value(value)

            events.append(event)

    return events


def create_security_event(connection):

    event = {
        "event_type": "network_connection",

        "timestamp": connection.get("ts"),

        "source": {
            "ip": connection.get("id.orig_h"),
            "port": connection.get("id.orig_p")
        },

        "destination": {
            "ip": connection.get("id.resp_h"),
            "port": connection.get("id.resp_p")
        },

        "protocol": connection.get("proto"),

        "service": connection.get("service"),

        "duration": connection.get("duration"),

        "bytes": {
            "source": connection.get("orig_bytes"),
            "destination": connection.get("resp_bytes")
        },

        "packets": {
            "source": connection.get("orig_pkts"),
            "destination": connection.get("resp_pkts")
        },

        "connection_state": connection.get("conn_state"),

        "history": connection.get("history"),

        "uid": connection.get("uid")
    }

    return event


def main():

    print("=" * 70)
    print("       ZEEK SECURITY EVENT PARSER")
    print("=" * 70)

    print("\nReading:")
    print(CONN_LOG)

    if not CONN_LOG.exists():

        print("\nERROR: conn.log not found.")
        return

    connections = read_zeek_log(CONN_LOG)

    print(f"\nConnections found: {len(connections)}")

    security_events = []

    for connection in connections:

        event = create_security_event(connection)

        security_events.append(event)

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            security_events,
            file,
            indent=4
        )

    print(
        f"\nSecurity events created: "
        f"{len(security_events)}"
    )

    print("\nSaved to:")
    print(OUTPUT_FILE)

    print("\nFirst security event:")

    if security_events:

        print(
            json.dumps(
                security_events[0],
                indent=4
            )
        )

    print("\n" + "=" * 70)
    print("PARSER COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()
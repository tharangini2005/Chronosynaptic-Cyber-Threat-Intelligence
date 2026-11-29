import subprocess
import sys
import time
from pathlib import Path


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

LOG_DIR = PROJECT_ROOT / "logs" / "live_zeek"

CAPTURE_DIR = LOG_DIR / "live_captures"

CAPTURE_DIR.mkdir(
    parents=True,
    exist_ok=True
)


# ============================================================
# CONFIGURATION
# ============================================================

DEFAULT_INTERFACE = "eth0"

DEFAULT_DURATION = 15


# ============================================================
# BANNER
# ============================================================

def banner():

    print("\n" + "=" * 70)
    print("        AI CYBER THREAT DETECTION")
    print("             LIVE CAPTURE ENGINE")
    print("=" * 70)


# ============================================================
# CHECK TSHARK
# ============================================================

def check_tshark():

    result = subprocess.run(
        [
            "which",
            "tshark"
        ],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:

        print(
            "[ERROR] tshark is not installed."
        )

        return False

    print(
        "[OK] tshark:",
        result.stdout.strip()
    )

    return True


# ============================================================
# LIVE CAPTURE
# ============================================================

def capture_packets(
    interface=DEFAULT_INTERFACE,
    duration=DEFAULT_DURATION
):

    timestamp = time.strftime(
        "%Y%m%d_%H%M%S"
    )

    output_file = (
        CAPTURE_DIR
        / f"live_capture_{timestamp}.pcapng"
    )

    print("\n" + "-" * 70)
    print("LIVE PACKET CAPTURE")
    print("-" * 70)

    print(
        "Interface :",
        interface
    )

    print(
        "Duration  :",
        duration,
        "seconds"
    )

    print(
        "Output    :",
        output_file
    )

    command = [

        "tshark",

        "-i",
        interface,

        "-a",
        f"duration:{duration}",

        "-w",
        str(output_file)
    ]

    print(
        "\n[RUN]",
        " ".join(command)
    )

    try:

        result = subprocess.run(
            command,
            cwd=PROJECT_ROOT,
            check=False
        )

    except KeyboardInterrupt:

        print(
            "\n[STOP] Capture interrupted."
        )

        return None

    except Exception as error:

        print(
            "\n[ERROR] Capture failed:"
        )

        print(error)

        return None

    if result.returncode != 0:

        print(
            "\n[ERROR] tshark returned:",
            result.returncode
        )

        return None

    if not output_file.exists():

        print(
            "\n[ERROR] Capture file was not created."
        )

        return None

    file_size = output_file.stat().st_size

    print(
        "\n[OK] Capture completed."
    )

    print(
        "File size:",
        file_size,
        "bytes"
    )

    return output_file


# ============================================================
# MAIN
# ============================================================

def main():

    banner()

    if not check_tshark():

        return 1

    interface = DEFAULT_INTERFACE

    duration = DEFAULT_DURATION

    if len(sys.argv) >= 2:

        interface = sys.argv[1]

    if len(sys.argv) >= 3:

        try:

            duration = int(
                sys.argv[2]
            )

        except ValueError:

            print(
                "[ERROR] Duration must be an integer."
            )

            return 1

    capture_file = capture_packets(
        interface,
        duration
    )

    if capture_file is None:

        return 1

    print("\n" + "=" * 70)

    print(
        "        LIVE CAPTURE COMPLETED"
    )

    print(
        "        Capture:",
        capture_file
    )

    print("=" * 70)

    return 0


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    raise SystemExit(
        main()
    )

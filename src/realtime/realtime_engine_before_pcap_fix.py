import subprocess
import sys
import time
from pathlib import Path


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

REALTIME_DIR = PROJECT_ROOT / "src" / "realtime"

LOG_DIR = PROJECT_ROOT / "logs" / "live_zeek"

LOG_DIR.mkdir(
    parents=True,
    exist_ok=True
)


# ============================================================
# PIPELINE SCRIPTS
# ============================================================

PIPELINE = [

    (
        "PORTSCAN ADVANCED FLOW FEATURES",
        REALTIME_DIR / "portscan_advanced_flow_features.py"
    ),

    (
        "PORTSCAN CICIDS FEATURE MAPPING",
        REALTIME_DIR / "portscan_cicids_mapper.py"
    ),

    (
        "PORTSCAN MACHINE LEARNING",
        REALTIME_DIR / "portscan_live_predict.py"
    ),

    (
        "BEHAVIORAL DETECTION",
        REALTIME_DIR / "portscan_behavioral_detector.py"
    ),

    (
        "DECISION FUSION",
        REALTIME_DIR / "decision_fusion.py"
    ),
]


# ============================================================
# DISPLAY
# ============================================================

def banner():

    print("\n" + "=" * 75)
    print("          AI CYBER THREAT DETECTION")
    print("              REAL-TIME ENGINE")
    print("=" * 75)


# ============================================================
# RUN COMMAND
# ============================================================

def run_script(name, script, args=None):

    print("\n" + "-" * 75)
    print(name)
    print("-" * 75)

    if not script.exists():

        print("[ERROR] Script not found:")
        print(script)

        return False

    command = [
        sys.executable,
        str(script)
    ]

    if args:
        command.extend(args)

    print("[RUN]", " ".join(command))

    try:

        result = subprocess.run(
            command,
            cwd=PROJECT_ROOT,
            check=False
        )

    except Exception as error:

        print("[ERROR] Could not start process:")
        print(error)

        return False

    if result.returncode != 0:

        print(
            f"[ERROR] {name} failed "
            f"with return code {result.returncode}"
        )

        return False

    print(f"[OK] {name} completed.")

    return True


# ============================================================
# CHECK OUTPUT
# ============================================================

def check_file(path, description):

    if path.exists():

        size = path.stat().st_size

        print(
            f"[OK] {description}: "
            f"{path.name} ({size} bytes)"
        )

        return True

    print(
        f"[WARNING] Missing {description}:"
    )

    print(path)

    return False


# ============================================================
# VALIDATE PIPELINE OUTPUT
# ============================================================

def validate_outputs():

    print("\n" + "=" * 75)
    print("              PIPELINE OUTPUT CHECK")
    print("=" * 75)

    outputs = [

        (
            LOG_DIR / "portscan_packet_features.json",
            "Packet features"
        ),

        (
            LOG_DIR / "portscan_cicids_features.csv",
            "CICIDS features"
        ),

        (
            LOG_DIR / "portscan_predictions.json",
            "ML predictions"
        ),

        (
            LOG_DIR / "behavioral_detection.json",
            "Behavioral detection"
        ),

        (
            LOG_DIR / "portscan_final_threat_verdict.json",
            "Final threat verdict"
        ),

        (
            LOG_DIR / "attack_chain_results.json",
            "Attack-chain results"
        ),
    ]

    success = True

    for path, description in outputs:

        if not check_file(
            path,
            description
        ):

            success = False

    return success


# ============================================================
# SINGLE PIPELINE EXECUTION
# ============================================================

def run_pipeline(pcap_file=None):

    banner()

    print("\nProject root:")
    print(PROJECT_ROOT)

    print("\nLive output directory:")
    print(LOG_DIR)

    # --------------------------------------------------------
    # Optional PCAP
    # --------------------------------------------------------

    if pcap_file:

        pcap_path = Path(pcap_file).resolve()

        if not pcap_path.exists():

            print(
                "\n[ERROR] PCAP file does not exist:"
            )

            print(pcap_path)

            return False

        print("\nInput PCAP:")
        print(pcap_path)

    else:

        print(
            "\n[INFO] No PCAP argument supplied."
        )

        print(
            "[INFO] Existing pipeline input configuration "
            "will be used."
        )

    # --------------------------------------------------------
    # Run stages
    # --------------------------------------------------------

    for name, script in PIPELINE:

        arguments = []

        # Advanced flow feature extractor accepts
        # a PCAP argument.

        if (
            pcap_file
            and script.name
            in {
                "portscan_advanced_flow_features.py",
                "advanced_flow_features.py"
            }
        ):

            arguments = [
                str(Path(pcap_file).resolve())
            ]

        success = run_script(
            name,
            script,
            arguments
        )

        if not success:

            print(
                "\n[PIPELINE STOPPED]"
            )

            print(
                f"Failed stage: {name}"
            )

            return False

    # --------------------------------------------------------
    # Validate
    # --------------------------------------------------------

    return validate_outputs()


# ============================================================
# MAIN
# ============================================================

def main():

    pcap_file = None

    if len(sys.argv) > 1:

        pcap_file = sys.argv[1]

    success = run_pipeline(
        pcap_file
    )

    print("\n" + "=" * 75)

    if success:

        print(
            "        REAL-TIME PIPELINE COMPLETED"
        )

        print(
            "        STATUS: SUCCESS"
        )

    else:

        print(
            "        REAL-TIME PIPELINE FAILED"
        )

        print(
            "        STATUS: ERROR"
        )

    print("=" * 75)

    return 0 if success else 1


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    raise SystemExit(
        main()
    )

import subprocess
import sys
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
# DEFAULT PCAP
# ============================================================

DEFAULT_PCAP = (
    LOG_DIR / "portscan_capture.pcapng"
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
# BANNER
# ============================================================

def banner():

    print("\n" + "=" * 75)

    print(
        "          AI CYBER THREAT DETECTION"
    )

    print(
        "              REAL-TIME ENGINE"
    )

    print("=" * 75)


# ============================================================
# RUN SCRIPT
# ============================================================

def run_script(
    name,
    script,
    arguments=None
):

    print("\n" + "-" * 75)
    print(name)
    print("-" * 75)

    if not script.exists():

        print(
            "[ERROR] Script not found:"
        )

        print(script)

        return False

    command = [
        sys.executable,
        str(script)
    ]

    if arguments:

        command.extend(
            arguments
        )

    print(
        "[RUN]",
        " ".join(command)
    )

    try:

        result = subprocess.run(
            command,
            cwd=PROJECT_ROOT,
            check=False
        )

    except Exception as error:

        print(
            "[ERROR] Process execution failed:"
        )

        print(error)

        return False

    if result.returncode != 0:

        print(
            f"[ERROR] {name} failed "
            f"with return code "
            f"{result.returncode}"
        )

        return False

    print(
        f"[OK] {name} completed."
    )

    return True


# ============================================================
# OUTPUT CHECK
# ============================================================

def check_file(
    path,
    description
):

    if path.exists():

        size = path.stat().st_size

        print(
            f"[OK] {description}: "
            f"{path.name} "
            f"({size} bytes)"
        )

        return True

    print(
        f"[WARNING] Missing {description}:"
    )

    print(path)

    return False


# ============================================================
# VALIDATE OUTPUTS
# ============================================================

def validate_outputs():

    print("\n" + "=" * 75)

    print(
        "              PIPELINE OUTPUT CHECK"
    )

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
# RUN PIPELINE
# ============================================================

def run_pipeline(
    pcap_file
):

    banner()

    print(
        "\nProject root:"
    )

    print(
        PROJECT_ROOT
    )

    print(
        "\nInput PCAP:"
    )

    print(
        pcap_file
    )

    print(
        "\nLive output directory:"
    )

    print(
        LOG_DIR
    )

    # --------------------------------------------------------
    # Check PCAP
    # --------------------------------------------------------

    if not pcap_file.exists():

        print(
            "\n[ERROR] PCAP file not found:"
        )

        print(
            pcap_file
        )

        return False

    print(
        "\n[OK] PCAP file found."
    )

    # --------------------------------------------------------
    # Stage 1
    # --------------------------------------------------------

    success = run_script(

        "PORTSCAN ADVANCED FLOW FEATURES",

        PIPELINE[0][1],

        [
            str(pcap_file)
        ]
    )

    if not success:

        return False

    # --------------------------------------------------------
    # Stage 2
    # --------------------------------------------------------

    success = run_script(

        "PORTSCAN CICIDS FEATURE MAPPING",

        PIPELINE[1][1]
    )

    if not success:

        return False

    # --------------------------------------------------------
    # Stage 3
    # --------------------------------------------------------

    success = run_script(

        "PORTSCAN MACHINE LEARNING",

        PIPELINE[2][1]
    )

    if not success:

        return False

    # --------------------------------------------------------
    # Stage 4
    # --------------------------------------------------------

    success = run_script(

        "BEHAVIORAL DETECTION",

        PIPELINE[3][1]
    )

    if not success:

        return False

    # --------------------------------------------------------
    # Stage 5
    # --------------------------------------------------------

    success = run_script(

        "DECISION FUSION",

        PIPELINE[4][1]
    )

    if not success:

        return False

    # --------------------------------------------------------
    # Validation
    # --------------------------------------------------------

    return validate_outputs()


# ============================================================
# MAIN
# ============================================================

def main():

    # --------------------------------------------------------
    # User supplied PCAP
    # --------------------------------------------------------

    if len(sys.argv) > 1:

        pcap_file = Path(
            sys.argv[1]
        ).resolve()

    else:

        pcap_file = DEFAULT_PCAP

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

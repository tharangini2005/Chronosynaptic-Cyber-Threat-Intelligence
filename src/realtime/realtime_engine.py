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
        "PORTSCAN MACHINE LEARNING DETECTION",
        REALTIME_DIR / "portscan_live_predict.py"
    ),

    (
        "PORTSCAN BEHAVIORAL DETECTION",
        REALTIME_DIR / "portscan_behavioral_detector.py"
    ),

    (
        "STABLE DECISION FUSION",
        REALTIME_DIR / "decision_fusion_STABLE_PORTSCAN.py"
    ),

    (
        "SECURITY INCIDENT REPORT GENERATION",
        REALTIME_DIR / "incident_report_generator.py"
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
        "        AUTOMATED REAL-TIME SECURITY PIPELINE"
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
        "              PIPELINE OUTPUT VALIDATION"
    )

    print("=" * 75)

    outputs = [

        (
            LOG_DIR / "portscan_packet_features.json",
            "PortScan packet features"
        ),

        (
            LOG_DIR / "portscan_cicids_features.csv",
            "CICIDS feature matrix"
        ),

        (
            LOG_DIR / "portscan_predictions.json",
            "Machine learning predictions"
        ),

        (
            LOG_DIR / "portscan_behavioral_results.json",
            "Behavioral detection results"
        ),

        (
            LOG_DIR / "portscan_final_threat_verdict.json",
            "Final fused threat verdict"
        ),

        (
            LOG_DIR / "security_incidents.json",
            "Security incident report"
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
        "\nOutput directory:"
    )

    print(
        LOG_DIR
    )


    # --------------------------------------------------------
    # CHECK PCAP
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
    # STAGE 1
    # ADVANCED FLOW FEATURES
    # --------------------------------------------------------

    success = run_script(

        PIPELINE[0][0],

        PIPELINE[0][1],

        [
            str(pcap_file)
        ]
    )

    if not success:

        return False


    # --------------------------------------------------------
    # STAGE 2
    # CICIDS FEATURE MAPPING
    # --------------------------------------------------------

    success = run_script(

        PIPELINE[1][0],

        PIPELINE[1][1]
    )

    if not success:

        return False


    # --------------------------------------------------------
    # STAGE 3
    # MACHINE LEARNING DETECTION
    # --------------------------------------------------------

    success = run_script(

        PIPELINE[2][0],

        PIPELINE[2][1]
    )

    if not success:

        return False


    # --------------------------------------------------------
    # STAGE 4
    # BEHAVIORAL DETECTION
    # --------------------------------------------------------

    success = run_script(

        PIPELINE[3][0],

        PIPELINE[3][1]
    )

    if not success:

        return False


    # --------------------------------------------------------
    # STAGE 5
    # DECISION FUSION
    # --------------------------------------------------------

    success = run_script(

        PIPELINE[4][0],

        PIPELINE[4][1]
    )

    if not success:

        return False


    # --------------------------------------------------------
    # STAGE 6
    # INCIDENT REPORT GENERATION
    # --------------------------------------------------------

    success = run_script(

        PIPELINE[5][0],

        PIPELINE[5][1]
    )

    if not success:

        return False


    # --------------------------------------------------------
    # VALIDATE OUTPUTS
    # --------------------------------------------------------

    return validate_outputs()


# ============================================================
# MAIN
# ============================================================

def main():

    # --------------------------------------------------------
    # USER SUPPLIED PCAP
    # --------------------------------------------------------

    if len(sys.argv) > 1:

        pcap_file = Path(
            sys.argv[1]
        ).resolve()

    else:

        pcap_file = DEFAULT_PCAP


    # --------------------------------------------------------
    # RUN PIPELINE
    # --------------------------------------------------------

    success = run_pipeline(
        pcap_file
    )


    # --------------------------------------------------------
    # FINAL STATUS
    # --------------------------------------------------------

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
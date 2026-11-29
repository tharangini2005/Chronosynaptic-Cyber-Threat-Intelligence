from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pathlib import Path
import json
from collections import Counter
from datetime import datetime
import subprocess
import sys


# ============================================================
# FASTAPI APPLICATION
# ============================================================

app = FastAPI(
    title="AI Cyber Threat Detection API",
    version="1.0.0"
)


# ============================================================
# CORS
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]

LOG_DIR = PROJECT_ROOT / "logs" / "live_zeek"

REALTIME_DIR = PROJECT_ROOT / "src" / "realtime"

PIPELINE_SCRIPT = (
    REALTIME_DIR / "realtime_engine.py"
)

DEFAULT_PCAP = (
    LOG_DIR / "portscan_capture.pcapng"
)


THREAT_FILE = (
    LOG_DIR / "portscan_final_threat_verdict.json"
)

INCIDENT_FILE = (
    LOG_DIR / "security_incidents.json"
)

BEHAVIOR_FILE = (
    LOG_DIR / "behavioral_detection_portscan.json"
)

PREDICTION_FILE = (
    LOG_DIR / "portscan_predictions.json"
)


# ============================================================
# PIPELINE STATUS
# ============================================================

pipeline_status = {
    "status": "IDLE",
    "message": "Detection pipeline is ready",
    "started_at": None,
    "completed_at": None
}


# ============================================================
# SAFE JSON LOADER
# ============================================================

def load_json(path):

    if not path.exists():
        return []

    try:

        with open(
            path,
            "r",
            encoding="utf-8"
        ) as file:

            return json.load(file)

    except Exception as error:

        print(
            f"Error loading {path}: {error}"
        )

        return []


# ============================================================
# ROOT API
# ============================================================

@app.get("/")
def home():

    return {
        "status": "running",
        "project": "AI Cyber Threat Detection",
        "message": "Backend API is working"
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/api/health")
def health():

    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat()
    }


# ============================================================
# RUN DETECTION PIPELINE
# ============================================================

@app.post("/api/run-pipeline")
def run_pipeline():

    global pipeline_status

    if pipeline_status["status"] == "RUNNING":

        return {
            "status": "RUNNING",
            "message": "Detection pipeline is already running"
        }

    if not PIPELINE_SCRIPT.exists():

        pipeline_status = {
            "status": "ERROR",
            "message": f"Pipeline script not found: {PIPELINE_SCRIPT}",
            "started_at": None,
            "completed_at": datetime.now().isoformat()
        }

        raise HTTPException(
            status_code=500,
            detail=f"Pipeline script not found: {PIPELINE_SCRIPT}"
        )

    if not DEFAULT_PCAP.exists():

        pipeline_status = {
            "status": "ERROR",
            "message": f"PCAP file not found: {DEFAULT_PCAP}",
            "started_at": None,
            "completed_at": datetime.now().isoformat()
        }

        raise HTTPException(
            status_code=404,
            detail=f"PCAP file not found: {DEFAULT_PCAP}"
        )

    started_at = datetime.now().isoformat()

    pipeline_status = {
        "status": "RUNNING",
        "message": "Detection pipeline is running",
        "started_at": started_at,
        "completed_at": None
    }

    try:

        result = subprocess.run(
            [
                sys.executable,
                str(PIPELINE_SCRIPT),
                str(DEFAULT_PCAP)
            ],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=300
        )

        completed_at = datetime.now().isoformat()

        if result.returncode == 0:

            pipeline_status = {
                "status": "COMPLETED",
                "message": "Detection pipeline completed successfully",
                "started_at": started_at,
                "completed_at": completed_at
            }

            return {
                "status": "COMPLETED",
                "message": "Detection pipeline completed successfully",
                "started_at": started_at,
                "completed_at": completed_at,
                "output": result.stdout[-5000:]
            }

        else:

            pipeline_status = {
                "status": "FAILED",
                "message": "Detection pipeline failed",
                "started_at": started_at,
                "completed_at": completed_at
            }

            return {
                "status": "FAILED",
                "message": "Detection pipeline failed",
                "started_at": started_at,
                "completed_at": completed_at,
                "error": result.stderr[-5000:],
                "output": result.stdout[-5000:]
            }

    except subprocess.TimeoutExpired:

        pipeline_status = {
            "status": "TIMEOUT",
            "message": "Detection pipeline exceeded 5 minute timeout",
            "started_at": started_at,
            "completed_at": datetime.now().isoformat()
        }

        return {
            "status": "TIMEOUT",
            "message": "Detection pipeline exceeded 5 minute timeout"
        }

    except Exception as error:

        pipeline_status = {
            "status": "ERROR",
            "message": str(error),
            "started_at": started_at,
            "completed_at": datetime.now().isoformat()
        }

        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


# ============================================================
# PIPELINE STATUS
# ============================================================

@app.get("/api/pipeline-status")
def get_pipeline_status():

    return pipeline_status


# ============================================================
# DASHBOARD SUMMARY
# ============================================================

@app.get("/api/dashboard/summary")
def dashboard_summary():

    threats = load_json(
        THREAT_FILE
    )

    incidents = load_json(
        INCIDENT_FILE
    )

    total_flows = len(threats)

    final_decisions = []

    risk_levels = []

    for threat in threats:

        decision = (
            threat.get("final_decision")
            or threat.get("final_classification")
            or threat.get("classification")
            or "Unknown"
        )

        risk = (
            threat.get("risk")
            or threat.get("risk_level")
            or "Unknown"
        )

        final_decisions.append(
            decision
        )

        risk_levels.append(
            risk
        )

    threat_counter = Counter(
        final_decisions
    )

    risk_counter = Counter(
        risk_levels
    )

    critical_threats = risk_counter.get(
        "CRITICAL",
        0
    )

    high_threats = risk_counter.get(
        "HIGH",
        0
    )

    medium_threats = risk_counter.get(
        "MEDIUM",
        0
    )

    low_threats = risk_counter.get(
        "LOW",
        0
    )

    benign_flows = sum(
        1
        for decision in final_decisions
        if str(decision).upper() == "BENIGN"
    )

    return {

        "total_threat_flows": total_flows,

        "critical_threats": critical_threats,

        "high_threats": high_threats,

        "medium_threats": medium_threats,

        "low_threats": low_threats,

        "benign_flows": benign_flows,

        "security_incidents": len(
            incidents
        ),

        "threat_distribution": dict(
            threat_counter
        ),

        "risk_distribution": dict(
            risk_counter
        ),

        "pipeline_status": pipeline_status,

        "last_updated": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    }


# ============================================================
# GET ALL THREATS
# ============================================================

@app.get("/api/threats")
def get_threats():

    threats = load_json(
        THREAT_FILE
    )

    return {
        "count": len(threats),
        "data": threats
    }


# ============================================================
# GET SECURITY INCIDENTS
# ============================================================

@app.get("/api/incidents")
def get_incidents():

    incidents = load_json(
        INCIDENT_FILE
    )

    return {
        "count": len(incidents),
        "data": incidents
    }


# ============================================================
# LIVE MONITORING
# ============================================================

@app.get("/api/live-monitoring")
def live_monitoring():

    threats = load_json(
        THREAT_FILE
    )

    recent_flows = threats[-20:]

    return {

        "status": "ACTIVE",

        "total_flows": len(
            threats
        ),

        "recent_flows": recent_flows,

        "timestamp": datetime.now().isoformat()
    }


# ============================================================
# ATTACK ANALYSIS
# ============================================================

@app.get("/api/attack-analysis")
def attack_analysis():

    threats = load_json(
        THREAT_FILE
    )

    incidents = load_json(
        INCIDENT_FILE
    )

    attack_types = Counter()

    source_ips = Counter()

    destination_ips = Counter()

    ports = Counter()

    for threat in threats:

        attack_type = (
            threat.get("final_decision")
            or "Unknown"
        )

        source_ip = (
            threat.get("source_ip")
            or "Unknown"
        )

        destination_ip = (
            threat.get("destination_ip")
            or "Unknown"
        )

        destination_port = (
            threat.get("destination_port")
            or threat.get("dest_port")
        )

        attack_types[
            str(attack_type)
        ] += 1

        source_ips[
            str(source_ip)
        ] += 1

        destination_ips[
            str(destination_ip)
        ] += 1

        if destination_port is not None:

            ports[
                str(destination_port)
            ] += 1

    return {

        "attack_types": dict(
            attack_types
        ),

        "top_source_ips": [
            {
                "ip": ip,
                "count": count
            }
            for ip, count in source_ips.most_common(10)
        ],

        "top_destination_ips": [
            {
                "ip": ip,
                "count": count
            }
            for ip, count in destination_ips.most_common(10)
        ],

        "top_ports": [
            {
                "port": port,
                "count": count
            }
            for port, count in ports.most_common(10)
        ],

        "incidents": incidents
    }


# ============================================================
# SYSTEM LOG STATUS
# ============================================================

@app.get("/api/system-logs")
def system_logs():

    files = [

        THREAT_FILE,

        INCIDENT_FILE,

        BEHAVIOR_FILE,

        PREDICTION_FILE
    ]

    logs = []

    for file_path in files:

        logs.append({

            "file": file_path.name,

            "exists": file_path.exists(),

            "size_bytes": (
                file_path.stat().st_size
                if file_path.exists()
                else 0
            ),

            "modified": (
                datetime.fromtimestamp(
                    file_path.stat().st_mtime
                ).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                if file_path.exists()
                else "N/A"
            )
        })

    return {

        "status": "SYSTEM OPERATIONAL",

        "log_directory": str(
            LOG_DIR
        ),

        "files": logs
    }
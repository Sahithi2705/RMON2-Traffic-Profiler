
from flask import Flask, render_template, request, redirect, url_for, flash
from werkzeug.utils import secure_filename
from pathlib import Path

from capture.pcap_reader import read_pcap
from capture.packet_capture import (
    capture_live,
    list_interfaces,
    analyze_live_packets
)

from analysis.traffic_analyzer import analyze_records
from analysis.bandwidth_calculator import calculate_bandwidth
from analysis.host_analyzer import analyze_hosts

from database.db import (
    initialize_database,
    save_analysis,
    get_history,
    get_session
)

from scapy.config import conf


# --------------------------------------------------
# FLASK CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.secret_key = "rmon2-demo-local-key"

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"

UPLOAD_DIR.mkdir(exist_ok=True)

conf.use_pcap = True

# Initialize database
initialize_database()


# --------------------------------------------------
# TRAFFIC PROCESSING
# --------------------------------------------------

def process_traffic(records, filename, capture_type):

    if not records:
        raise ValueError("No packets available for analysis.")

    # Protocol and application analysis
    analysis = analyze_records(records)

    records = analysis["records"]

    # Bandwidth analysis
    bandwidth = calculate_bandwidth(records)

    bandwidth["total_packets"] = len(records)

    # Host analysis
    hosts = analyze_hosts(records)

    # Save complete analysis to database
    session_id = save_analysis(
        filename,
        capture_type,
        bandwidth,
        hosts,
        analysis["protocols"]
    )

    return session_id


# --------------------------------------------------
# RECOMMENDATION ENGINE
# --------------------------------------------------

def generate_recommendations(data):

    recommendations = []

    for app_data in data["applications"]:

        app_name = app_data["application"]
        percentage = app_data["percentage"]

        if percentage > 50:

            recommendations.append(
                f"{app_name} accounts for {percentage}% "
                "of captured traffic. Review its usage "
                "and consider appropriate traffic management."
            )

        elif app_name == "Other" and percentage > 20:

            recommendations.append(
                "A significant amount of traffic is unidentified. "
                "Review the protocol and port information."
            )

    if not recommendations:

        recommendations.append(
            "No application exceeded the configured traffic "
            "threshold. Continue monitoring network usage."
        )

    return recommendations


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/")
def index():

    history = get_history()

    latest = None
    recommendations = []

    if history:

        latest = get_session(history[0]["id"])

        if latest:
            recommendations = generate_recommendations(latest)

    return render_template(
        "index.html",
        history=history,
        latest=latest,
        interfaces=list_interfaces(),
        recommendations=recommendations
    )


# --------------------------------------------------
# OFFLINE PCAP UPLOAD
# --------------------------------------------------

@app.route("/upload", methods=["POST"])
def upload():

    file = request.files.get("pcap_file")

    if not file or not file.filename:

        flash("Please select a PCAP or PCAPNG file.")

        return redirect(url_for("index"))

    filename = secure_filename(file.filename)

    if not filename.lower().endswith((".pcap", ".pcapng")):

        flash("Only PCAP and PCAPNG files are supported.")

        return redirect(url_for("index"))

    path = UPLOAD_DIR / filename

    try:

        file.save(path)

        # Read captured packets
        records = read_pcap(path)

        if not records:

            raise ValueError(
                "The uploaded file contains no readable packets."
            )

        # Process and save analysis
        session_id = process_traffic(
            records,
            filename,
            "Offline PCAP"
        )

        flash("PCAP analysis completed successfully!")

        return redirect(
            url_for("report", session_id=session_id)
        )

    except Exception as error:

        flash(f"PCAP analysis failed: {error}")

        return redirect(url_for("index"))


# --------------------------------------------------
# LIVE PACKET CAPTURE
# --------------------------------------------------

@app.route("/live", methods=["POST"])
def live():

    interface = request.form.get("interface")

    try:

        if not interface:
            raise ValueError("Please select a network interface.")

        # Capture live packets
        packets = capture_live(
            interface=interface,
            count=100,
            timeout=15,
            output_file=str(UPLOAD_DIR / "live_capture.pcap")
        )

        # Convert packets into records
        records = analyze_live_packets(packets)

        if not records:

            raise ValueError(
                "No packets captured. Try another interface."
            )

        # Process and save analysis
        session_id = process_traffic(
            records,
            "live_capture.pcap",
            "Live Capture"
        )

        flash("Live traffic analysis completed successfully!")

        return redirect(
            url_for("report", session_id=session_id)
        )

    except Exception as error:

        flash(f"Live capture failed: {error}")

        return redirect(url_for("index"))


# --------------------------------------------------
# ANALYSIS REPORT
# --------------------------------------------------

@app.route("/report/<int:session_id>")
def report(session_id):

    data = get_session(session_id)

    if not data:

        flash("Analysis session not found.")

        return redirect(url_for("index"))

    recommendations = generate_recommendations(data)

    return render_template(
        "index.html",
        history=get_history(),
        latest=data,
        interfaces=list_interfaces(),
        recommendations=recommendations
    )


# --------------------------------------------------
# HISTORICAL ANALYSIS
# --------------------------------------------------

@app.route("/history")
def history():

    return render_template(
        "history.html",
        history=get_history()
    )


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    print("\n====================================")
    print("     RMON2 TRAFFIC PROFILER")
    print("====================================")
    print("Database initialized.")
    print("Starting Flask application...")
    print("Open: http://127.0.0.1:5000")
    print("====================================\n")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

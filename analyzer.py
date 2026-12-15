"""
analyzer.py - Flask Web Application Entry Point

This is the main Flask application for the Security Log Analyzer.
It serves the web UI and coordinates between the parser, report_generator,
and Flask routes to provide a full web-based log analysis experience.

Features:
- File upload endpoint (accepts .log and .txt files)
- Dashboard view with security statistics
- CSV report download
- Suspicious events table

Author: Security Log Analyzer Team
License: MIT
"""

import os
import secrets
import uuid
from datetime import datetime
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    send_file,
    session,
)
from werkzeug.utils import secure_filename

# Import existing modules (no modification needed)
from parser import parse_multiple_files
from correlation import correlate_incidents
from report_generator import (
    compute_statistics,
    export_to_csv,
    save_suspicious_events,
    ensure_reports_directory,
)


# =============================================================================
# Flask Application Setup
# =============================================================================

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

# Directories
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
ALLOWED_EXTENSIONS = {"log", "txt"}

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max upload


# =============================================================================
# Template Context Processor
# =============================================================================

@app.context_processor
def inject_globals():
    """Inject global variables into every Jinja2 template context."""
    return {"now": datetime.now()}


# =============================================================================
# Helpers
# =============================================================================

def allowed_file(filename):
    """
    Check whether the uploaded filename has an allowed extension.

    Args:
        filename (str): The name of the uploaded file.

    Returns:
        bool: True if the extension is in ALLOWED_EXTENSIONS.
    """
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def ensure_directories():
    """Create required directories if they don't already exist."""
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(REPORTS_DIR, exist_ok=True)


# =============================================================================
# Routes
# =============================================================================

@app.route("/", methods=["GET"])
def index():
    """
    Homepage — renders the file upload form.

    Returns:
        Response: Rendered index.html template.
    """
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Handle file uploads and run security analysis.

    Accepts one or more .log/.txt files, saves them temporarily,
    runs the existing parser pipeline, computes statistics, exports
    the CSV report and suspicious events log, then redirects to the
    dashboard.

    Returns:
        Response: Redirect to the dashboard view with results in session,
                  or back to index with a flash error message.
    """
    ensure_directories()

    if "log_files" not in request.files:
        flash("No files selected. Please upload at least one log file.", "danger")
        return redirect(url_for("index"))

    uploaded_files = request.files.getlist("log_files")

    if not uploaded_files or all(f.filename == "" for f in uploaded_files):
        flash("No files selected. Please upload at least one log file.", "danger")
        return redirect(url_for("index"))

    # Save valid uploaded files to the upload folder
    saved_paths = []
    rejected_files = []

    for file in uploaded_files:
        if file and file.filename and allowed_file(file.filename):
            # Normalize the client-supplied name before using it on disk.
            # The UUID prevents collisions between repeated uploads.
            cleaned_name = secure_filename(file.filename)
            if not cleaned_name:
                rejected_files.append(file.filename)
                continue
            safe_name = f"{uuid.uuid4().hex}_{cleaned_name}"
            dest_path = os.path.join(UPLOAD_FOLDER, safe_name)
            file.save(dest_path)
            saved_paths.append(dest_path)
        elif file and file.filename:
            rejected_files.append(file.filename)

    if rejected_files:
        flash(
            f"Skipped unsupported file(s): {', '.join(rejected_files)}. "
            "Only .log and .txt files are accepted.",
            "warning",
        )

    if not saved_paths:
        flash("No valid log files were uploaded.", "danger")
        return redirect(url_for("index"))

    # --- Run the existing parsing pipeline ---
    all_entries, parse_errors = parse_multiple_files(saved_paths)

    if parse_errors:
        for _, err_msg in parse_errors:
            flash(f"Parse warning: {err_msg}", "warning")

    if not all_entries:
        flash("No log entries could be parsed from the uploaded files.", "warning")
        return redirect(url_for("index"))

    # Compute statistics using existing report_generator module
    stats = compute_statistics(all_entries)

    # Export CSV report (returns paths to detail + summary CSV files)
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_name = f"security_report_{timestamp_str}"
    detail_csv, summary_csv = export_to_csv(all_entries, stats, report_name)

    # Save suspicious events log
    susp_log_path = save_suspicious_events(all_entries)

    # Build suspicious events list for the dashboard table (top 50)
    suspicious_events = [
        e.to_dict() for e in all_entries if e.is_suspicious
    ][:50]

    # Store results in session for the dashboard route
    session["stats"] = {
        "total_logs": stats["total_logs"],
        "failed_logins": stats["failed_logins"],
        "critical_events": stats["critical_events"],
        "suspicious_count": stats["suspicious_count"],
        "unique_ips": stats["unique_ips"],
        "severity_counts": stats["severity_counts"],
        "top_suspicious_ips": stats["top_suspicious_ips"],
        "brute_force_candidates": stats["brute_force_candidates"],
        "event_type_counts": stats["event_type_counts"],
        "usernames_targeted": stats["usernames_targeted"],
    }
    session["suspicious_events"] = suspicious_events
    session["incident_findings"] = [finding.to_dict() for finding in correlate_incidents(all_entries)]
    session["detail_csv"] = os.path.basename(detail_csv)
    session["summary_csv"] = os.path.basename(summary_csv)
    session["generated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    """
    Render the analysis results dashboard.

    Reads analysis results from the session and renders the dashboard
    template with statistics, top suspicious IPs, and the suspicious
    events table.

    Returns:
        Response: Rendered dashboard.html, or redirect to index if
                  no session data is present.
    """
    stats = session.get("stats")
    if not stats:
        flash("No analysis results found. Please upload a log file first.", "info")
        return redirect(url_for("index"))

    suspicious_events = session.get("suspicious_events", [])
    incident_findings = session.get("incident_findings", [])
    detail_csv = session.get("detail_csv", "")
    summary_csv = session.get("summary_csv", "")
    generated_at = session.get("generated_at", "")

    return render_template(
        "dashboard.html",
        stats=stats,
        suspicious_events=suspicious_events,
        incident_findings=incident_findings,
        detail_csv=detail_csv,
        summary_csv=summary_csv,
        generated_at=generated_at,
    )



@app.route("/demo")
def demo():
    """
    Demo route — runs analysis on the bundled sample.log file.

    Useful for previewing the dashboard without uploading a file.
    Redirects to the dashboard after loading the sample log.

    Returns:
        Response: Redirect to dashboard with sample analysis in session.
    """
    ensure_directories()

    sample_log = os.path.join(BASE_DIR, "sample_logs", "sample.log")
    if not os.path.isfile(sample_log):
        flash("Sample log file not found.", "danger")
        return redirect(url_for("index"))

    all_entries, _ = parse_multiple_files([sample_log])
    stats = compute_statistics(all_entries)

    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    detail_csv, summary_csv = export_to_csv(
        all_entries, stats, f"demo_report_{timestamp_str}"
    )
    save_suspicious_events(all_entries)

    suspicious_events = [e.to_dict() for e in all_entries if e.is_suspicious][:50]

    session["stats"] = {
        "total_logs": stats["total_logs"],
        "failed_logins": stats["failed_logins"],
        "critical_events": stats["critical_events"],
        "suspicious_count": stats["suspicious_count"],
        "unique_ips": stats["unique_ips"],
        "severity_counts": stats["severity_counts"],
        "top_suspicious_ips": stats["top_suspicious_ips"],
        "brute_force_candidates": stats["brute_force_candidates"],
        "event_type_counts": stats["event_type_counts"],
        "usernames_targeted": stats["usernames_targeted"],
    }
    session["suspicious_events"] = suspicious_events
    session["incident_findings"] = [finding.to_dict() for finding in correlate_incidents(all_entries)]
    session["detail_csv"] = os.path.basename(detail_csv)
    session["summary_csv"] = os.path.basename(summary_csv)
    session["generated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return redirect(url_for("dashboard"))


@app.route("/download/<filename>")

def download_report(filename):
    """
    Serve a generated CSV report file for download.

    Only files inside the reports directory can be served,
    preventing directory traversal attacks.

    Args:
        filename (str): The CSV filename to download.

    Returns:
        Response: The file as an attachment, or a 404 if not found.
    """
    # Security: only allow files from the reports directory
    safe_path = os.path.join(REPORTS_DIR, os.path.basename(filename))

    if not os.path.isfile(safe_path):
        flash(f"Report file '{filename}' not found.", "danger")
        return redirect(url_for("dashboard"))

    return send_file(
        safe_path,
        as_attachment=True,
        download_name=filename,
        mimetype="text/csv",
    )


# =============================================================================
# Error Handlers
# =============================================================================

@app.errorhandler(413)
def request_entity_too_large(error):
    """Handle file uploads that exceed the size limit."""
    flash("File too large. Maximum allowed size is 16 MB.", "danger")
    return redirect(url_for("index"))


@app.errorhandler(404)
def page_not_found(error):
    """Handle 404 errors."""
    return render_template("404.html"), 404


# =============================================================================
# Application Entry Point
# =============================================================================

if __name__ == "__main__":
    ensure_directories()
    ensure_reports_directory()

    print("=" * 55)
    print("  Security Log Analyzer - Flask Web Application")
    print("=" * 55)

    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
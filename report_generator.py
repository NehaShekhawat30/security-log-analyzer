"""
report_generator.py - Security Report Generator Module

This module generates security analysis reports from parsed log entries.
It provides functionality to:
- Print a formatted security summary to the console
- Export detailed reports to CSV files
- Save suspicious events to a dedicated log file

Author: Security Log Analyzer Team
License: MIT
"""

import csv
import os
from datetime import datetime
from collections import Counter


# =============================================================================
# Report Directory Setup
# =============================================================================

# Default output directories (relative to project root)
REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
SUSPICIOUS_LOG = os.path.join(REPORTS_DIR, "suspicious_events.log")


def ensure_reports_directory():
    """
    Create the reports directory if it does not exist.

    Returns:
        str: Absolute path to the reports directory.
    """
    os.makedirs(REPORTS_DIR, exist_ok=True)
    return REPORTS_DIR


# =============================================================================
# Analysis Functions
# =============================================================================

def compute_statistics(entries):
    """
    Compute comprehensive statistics from parsed log entries.

    Analyzes the log entries to generate counts by severity, event type,
    and identifies the most active suspicious IP addresses.

    Args:
        entries (list): List of LogEntry objects.

    Returns:
        dict: A dictionary containing:
            - total_logs (int): Total number of log entries
            - severity_counts (dict): Count per severity level
            - event_type_counts (dict): Count per event type
            - failed_logins (int): Total failed login attempts
            - critical_events (int): Total critical security events
            - suspicious_count (int): Total suspicious entries
            - top_suspicious_ips (list): Top 10 suspicious IPs with counts
            - unique_ips (int): Total unique IP addresses found
            - brute_force_candidates (dict): IPs with 5+ failed logins
            - usernames_targeted (list): Most targeted usernames
    """
    # Initialize counters
    severity_counts = Counter()
    event_type_counts = Counter()
    ip_counter = Counter()
    failed_login_ips = Counter()
    username_counter = Counter()
    suspicious_count = 0

    for entry in entries:
        # Count by severity
        severity_counts[entry.severity] += 1

        # Count by event type
        event_type_counts[entry.event_type] += 1

        # Count suspicious entries
        if entry.is_suspicious:
            suspicious_count += 1

        # Track IP addresses involved in suspicious activity
        if entry.ip_address:
            ip_counter[entry.ip_address] += 1
            if entry.event_type == "failed_login":
                failed_login_ips[entry.ip_address] += 1

        # Track targeted usernames
        if entry.username and entry.is_suspicious:
            username_counter[entry.username] += 1

    # Identify brute force candidates (5+ failed logins from same IP)
    brute_force_candidates = {
        ip: count
        for ip, count in failed_login_ips.items()
        if count >= 5
    }

    return {
        "total_logs": len(entries),
        "severity_counts": dict(severity_counts),
        "event_type_counts": dict(event_type_counts),
        "failed_logins": event_type_counts.get("failed_login", 0),
        "critical_events": severity_counts.get("CRITICAL", 0),
        "suspicious_count": suspicious_count,
        "top_suspicious_ips": failed_login_ips.most_common(10),
        "unique_ips": len(ip_counter),
        "brute_force_candidates": brute_force_candidates,
        "usernames_targeted": username_counter.most_common(10),
    }


# =============================================================================
# Console Report
# =============================================================================

def print_security_summary(stats, errors=None):
    """
    Print a formatted security analysis summary to the console.

    Displays a visually structured report with severity breakdowns,
    event statistics, and suspicious IP information.

    Args:
        stats (dict): Statistics dictionary from compute_statistics().
        errors (list): Optional list of (filepath, error_msg) tuples
                       for files that failed to parse.
    """
    width = 60
    border = "=" * width
    divider = "-" * width

    print()
    print(border)
    print("  SECURITY LOG ANALYSIS REPORT".center(width))
    print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}".center(width))
    print(border)

    # --- Overview ---
    print()
    print("  OVERVIEW")
    print(f"  {divider}")
    print(f"  Total Log Entries Analyzed : {stats['total_logs']:,}")
    print(f"  Unique IP Addresses        : {stats['unique_ips']:,}")
    print(f"  Suspicious Events          : {stats['suspicious_count']:,}")
    print()

    # --- Severity Breakdown ---
    print("  SEVERITY BREAKDOWN")
    print(f"  {divider}")
    severity_order = ["CRITICAL", "ERROR", "WARNING", "INFO"]
    severity_icons = {
        "CRITICAL": "[!!!]",
        "ERROR": "[!!] ",
        "WARNING": "[!]  ",
        "INFO": "[i]  ",
    }
    for level in severity_order:
        count = stats["severity_counts"].get(level, 0)
        icon = severity_icons.get(level, "     ")
        bar = "#" * min(count, 40)
        print(f"  {icon} {level:<10} : {count:>6,}  {bar}")
    print()

    # --- Key Findings ---
    print("  KEY SECURITY FINDINGS")
    print(f"  {divider}")
    print(f"  Failed Login Attempts      : {stats['failed_logins']:,}")
    print(f"  Critical Security Events   : {stats['critical_events']:,}")
    print(f"  Unauthorized Access Events : "
          f"{stats['event_type_counts'].get('unauthorized_access', 0):,}")
    print(f"  Error Events               : "
          f"{stats['event_type_counts'].get('error', 0):,}")
    print()

    # --- Top Suspicious IPs ---
    if stats["top_suspicious_ips"]:
        print("  TOP SUSPICIOUS IP ADDRESSES")
        print(f"  {divider}")
        print(f"  {'Rank':<6} {'IP Address':<20} {'Failed Logins':<15}")
        print(f"  {'----':<6} {'----------':<20} {'-------------':<15}")
        for rank, (ip, count) in enumerate(stats["top_suspicious_ips"], 1):
            alert = " ** BRUTE FORCE" if count >= 5 else ""
            print(f"  {rank:<6} {ip:<20} {count:<15}{alert}")
        print()

    # --- Brute Force Alerts ---
    if stats["brute_force_candidates"]:
        print("  *** BRUTE FORCE ALERT ***")
        print(f"  {divider}")
        for ip, count in stats["brute_force_candidates"].items():
            print(f"  [ALERT] IP {ip} has {count} failed login attempts!")
        print()

    # --- Targeted Usernames ---
    if stats["usernames_targeted"]:
        print("  MOST TARGETED USERNAMES")
        print(f"  {divider}")
        for username, count in stats["usernames_targeted"]:
            print(f"  - {username:<20} ({count} suspicious events)")
        print()

    # --- File Errors ---
    if errors:
        print("  FILE PROCESSING ERRORS")
        print(f"  {divider}")
        for filepath, error_msg in errors:
            print(f"  [ERROR] {os.path.basename(filepath)}: {error_msg}")
        print()

    print(border)
    print()


# =============================================================================
# CSV Report Export
# =============================================================================

def export_to_csv(entries, stats, output_filename=None):
    """
    Export the analysis results to a CSV file.

    Creates two CSV files:
    1. A detailed log of all parsed entries
    2. A summary statistics file

    Args:
        entries (list): List of LogEntry objects.
        stats (dict): Statistics dictionary from compute_statistics().
        output_filename (str): Optional custom filename for the report.
                               Defaults to a timestamped filename.

    Returns:
        tuple: (detail_path, summary_path) - Paths to the generated CSV files.
    """
    ensure_reports_directory()

    # Generate default filename with timestamp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if output_filename is None:
        output_filename = f"security_report_{timestamp}"

    # Remove .csv extension if provided (we'll add it)
    output_filename = output_filename.replace(".csv", "")

    # --- Detailed Report ---
    detail_path = os.path.join(REPORTS_DIR, f"{output_filename}_details.csv")
    detail_headers = [
        "Line Number",
        "Source File",
        "Timestamp",
        "Severity",
        "Event Type",
        "IP Address",
        "Username",
        "Suspicious",
        "Details",
        "Raw Log Line",
    ]

    with open(detail_path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(detail_headers)

        for entry in entries:
            writer.writerow([
                entry.line_number,
                os.path.basename(entry.source_file),
                entry.timestamp,
                entry.severity,
                entry.event_type,
                entry.ip_address,
                entry.username,
                "Yes" if entry.is_suspicious else "No",
                entry.details,
                entry.raw_line,
            ])

    print(f"  [+] Detailed report saved: {detail_path}")

    # --- Summary Report ---
    summary_path = os.path.join(REPORTS_DIR, f"{output_filename}_summary.csv")

    with open(summary_path, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)

        # Report header
        writer.writerow(["Security Log Analysis Summary"])
        writer.writerow([
            "Generated",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ])
        writer.writerow([])

        # Overview
        writer.writerow(["Metric", "Value"])
        writer.writerow(["Total Log Entries", stats["total_logs"]])
        writer.writerow(["Unique IP Addresses", stats["unique_ips"]])
        writer.writerow(["Suspicious Events", stats["suspicious_count"]])
        writer.writerow(["Failed Login Attempts", stats["failed_logins"]])
        writer.writerow(["Critical Events", stats["critical_events"]])
        writer.writerow([])

        # Severity breakdown
        writer.writerow(["Severity Level", "Count"])
        for level in ["CRITICAL", "ERROR", "WARNING", "INFO"]:
            count = stats["severity_counts"].get(level, 0)
            writer.writerow([level, count])
        writer.writerow([])

        # Top suspicious IPs
        writer.writerow(["Suspicious IP Address", "Failed Login Count"])
        for ip, count in stats["top_suspicious_ips"]:
            writer.writerow([ip, count])
        writer.writerow([])

        # Brute force candidates
        if stats["brute_force_candidates"]:
            writer.writerow(["Brute Force Candidate IP", "Attempt Count"])
            for ip, count in stats["brute_force_candidates"].items():
                writer.writerow([ip, count])

    print(f"  [+] Summary report saved : {summary_path}")

    return detail_path, summary_path


# =============================================================================
# Suspicious Events Log
# =============================================================================

def save_suspicious_events(entries, output_path=None):
    """
    Save all suspicious events to a dedicated log file.

    Filters log entries for suspicious events and writes them to
    a structured log file for further investigation.

    Args:
        entries (list): List of LogEntry objects.
        output_path (str): Optional custom path for the output file.
                           Defaults to 'reports/suspicious_events.log'.

    Returns:
        str: Path to the generated suspicious events log file.
    """
    ensure_reports_directory()

    if output_path is None:
        output_path = SUSPICIOUS_LOG

    # Filter suspicious entries
    suspicious = [e for e in entries if e.is_suspicious]

    with open(output_path, "w", encoding="utf-8") as f:
        # Write header
        f.write("=" * 70 + "\n")
        f.write("  SUSPICIOUS EVENTS LOG\n")
        f.write(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"  Total Suspicious Events: {len(suspicious)}\n")
        f.write("=" * 70 + "\n\n")

        if not suspicious:
            f.write("No suspicious events detected.\n")
        else:
            for i, entry in enumerate(suspicious, 1):
                f.write(f"--- Event #{i} ---\n")
                f.write(f"  Severity   : {entry.severity}\n")
                f.write(f"  Type       : {entry.event_type}\n")
                f.write(f"  Source     : {os.path.basename(entry.source_file)} "
                        f"(line {entry.line_number})\n")
                f.write(f"  Timestamp  : {entry.timestamp or 'N/A'}\n")
                f.write(f"  IP Address : {entry.ip_address or 'N/A'}\n")
                f.write(f"  Username   : {entry.username or 'N/A'}\n")
                f.write(f"  Details    : {entry.details}\n")
                f.write(f"  Raw Log    : {entry.raw_line}\n")
                f.write("\n")

    print(f"  [+] Suspicious events log: {output_path}")
    print(f"      ({len(suspicious)} suspicious events recorded)")

    return output_path

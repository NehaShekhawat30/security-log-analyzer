"""
parser.py - Security Log Parser Module

This module provides functions to parse security log files using regular
expressions. It identifies and categorizes various security events including
failed login attempts, unauthorized access, error messages, and critical
security events.

Author: Security Log Analyzer Team
License: MIT
"""

import re
import os
from datetime import datetime


# =============================================================================
# Regular Expression Patterns for Security Event Detection
# =============================================================================

# Pattern to match common log timestamp formats
# Supports: 2024-01-15 10:30:45, Jan 15 10:30:45, 15/Jan/2024:10:30:45
TIMESTAMP_PATTERNS = [
    r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}",        # ISO format
    r"[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}",     # Syslog format
    r"\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}",     # Apache format
]

# Patterns for detecting security events
PATTERNS = {
    "failed_login": re.compile(
        r"(failed\s+(password|login|authentication)|"
        r"authentication\s+fail(ure|ed)|"
        r"invalid\s+(user|password|credentials)|"
        r"login\s+fail(ure|ed)|"
        r"access\s+denied.*login|"
        r"unauthorized\s+login\s+attempt)",
        re.IGNORECASE
    ),
    "unauthorized_access": re.compile(
        r"(unauthorized\s+access|"
        r"permission\s+denied|"
        r"access\s+forbidden|"
        r"403\s+forbidden|"
        r"privilege\s+escalation|"
        r"unauthorized\s+attempt|"
        r"access\s+violation|"
        r"security\s+violation)",
        re.IGNORECASE
    ),
    "critical_event": re.compile(
        r"(CRITICAL|EMERGENCY|ALERT|"
        r"root\s+compromise|"
        r"brute\s*force|"
        r"malware\s+detected|"
        r"intrusion\s+detected|"
        r"data\s+breach|"
        r"ransomware|"
        r"ddos|"
        r"exploit\s+attempt|"
        r"rootkit|"
        r"backdoor\s+detected|"
        r"system\s+compromise)",
        re.IGNORECASE
    ),
    "error": re.compile(
        r"(ERROR|error\s+occurred|"
        r"exception|traceback|"
        r"segmentation\s+fault|"
        r"service\s+(failed|crashed)|"
        r"connection\s+(refused|timed\s+out|reset)|"
        r"disk\s+(full|failure)|"
        r"out\s+of\s+memory)",
        re.IGNORECASE
    ),
    "warning": re.compile(
        r"(WARNING|WARN|"
        r"suspicious\s+activity|"
        r"unusual\s+traffic|"
        r"rate\s+limit|"
        r"threshold\s+exceeded|"
        r"certificate\s+expir|"
        r"deprecated)",
        re.IGNORECASE
    ),
}

# Pattern to extract IP addresses (IPv4)
IP_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

# Pattern to extract usernames from common log formats
USERNAME_PATTERN = re.compile(
    r"(?:user[=:\s]+|for\s+(?:invalid\s+)?user\s+|"
    r"account[=:\s]+)([a-zA-Z0-9._-]+)",
    re.IGNORECASE
)


# =============================================================================
# Data Structures
# =============================================================================

class LogEntry:
    """
    Represents a single parsed log entry with its metadata.

    Attributes:
        raw_line (str): The original log line.
        line_number (int): Line number in the source file.
        source_file (str): Path to the source log file.
        timestamp (str): Extracted timestamp string.
        severity (str): Categorized severity level (INFO/WARNING/ERROR/CRITICAL).
        event_type (str): Type of security event detected.
        ip_address (str): Extracted IP address, if any.
        username (str): Extracted username, if any.
        is_suspicious (bool): Whether this entry is flagged as suspicious.
        details (str): Additional details about the event.
    """

    def __init__(self, raw_line, line_number=0, source_file=""):
        self.raw_line = raw_line.strip()
        self.line_number = line_number
        self.source_file = source_file
        self.timestamp = ""
        self.severity = "INFO"
        self.event_type = "general"
        self.ip_address = ""
        self.username = ""
        self.is_suspicious = False
        self.details = ""

    def __repr__(self):
        return (
            f"LogEntry(severity={self.severity}, type={self.event_type}, "
            f"ip={self.ip_address}, line={self.line_number})"
        )

    def to_dict(self):
        """Convert the log entry to a dictionary for report generation."""
        return {
            "line_number": self.line_number,
            "source_file": os.path.basename(self.source_file),
            "timestamp": self.timestamp,
            "severity": self.severity,
            "event_type": self.event_type,
            "ip_address": self.ip_address,
            "username": self.username,
            "is_suspicious": self.is_suspicious,
            "details": self.details,
            "raw_line": self.raw_line,
        }


# =============================================================================
# Parsing Functions
# =============================================================================

def extract_timestamp(line):
    """
    Extract a timestamp from a log line.

    Tries multiple common timestamp formats and returns the first match.

    Args:
        line (str): A single log line.

    Returns:
        str: The extracted timestamp string, or empty string if none found.
    """
    for pattern in TIMESTAMP_PATTERNS:
        match = re.search(pattern, line)
        if match:
            return match.group(0)
    return ""


def extract_ip_address(line):
    """
    Extract an IPv4 address from a log line.

    Args:
        line (str): A single log line.

    Returns:
        str: The first IPv4 address found, or empty string if none found.
    """
    match = IP_PATTERN.search(line)
    return match.group(0) if match else ""


def extract_username(line):
    """
    Extract a username from a log line.

    Looks for common patterns like 'user=xxx', 'for user xxx', etc.

    Args:
        line (str): A single log line.

    Returns:
        str: The extracted username, or empty string if none found.
    """
    match = USERNAME_PATTERN.search(line)
    return match.group(1) if match else ""


def classify_log_entry(line):
    """
    Classify a log line into a severity level and event type.

    Checks the line against all defined patterns in order of severity
    (CRITICAL > ERROR > WARNING > INFO). Returns the highest matching
    severity and corresponding event type.

    Args:
        line (str): A single log line.

    Returns:
        tuple: (severity, event_type, is_suspicious, details)
            - severity (str): One of 'CRITICAL', 'ERROR', 'WARNING', 'INFO'
            - event_type (str): The type of event detected
            - is_suspicious (bool): Whether the event is suspicious
            - details (str): Description of the detected event
    """
    # Check for critical events first (highest priority)
    if PATTERNS["critical_event"].search(line):
        details = "Critical security event detected"
        match = PATTERNS["critical_event"].search(line)
        if match:
            details = f"Critical event: {match.group(0).strip()}"
        return "CRITICAL", "critical_event", True, details

    # Check for failed login attempts
    if PATTERNS["failed_login"].search(line):
        details = "Failed login attempt detected"
        match = PATTERNS["failed_login"].search(line)
        if match:
            details = f"Failed login: {match.group(0).strip()}"
        return "WARNING", "failed_login", True, details

    # Check for unauthorized access
    if PATTERNS["unauthorized_access"].search(line):
        details = "Unauthorized access attempt detected"
        match = PATTERNS["unauthorized_access"].search(line)
        if match:
            details = f"Unauthorized: {match.group(0).strip()}"
        return "ERROR", "unauthorized_access", True, details

    # Check for errors
    if PATTERNS["error"].search(line):
        details = "Error event detected"
        match = PATTERNS["error"].search(line)
        if match:
            details = f"Error: {match.group(0).strip()}"
        return "ERROR", "error", False, details

    # Check for warnings
    if PATTERNS["warning"].search(line):
        details = "Warning event detected"
        match = PATTERNS["warning"].search(line)
        if match:
            details = f"Warning: {match.group(0).strip()}"
        return "WARNING", "warning", False, details

    # Default: informational
    return "INFO", "general", False, "Standard log entry"


def parse_line(line, line_number=0, source_file=""):
    """
    Parse a single log line and return a LogEntry object.

    Extracts all available metadata including timestamp, IP address,
    username, and classifies the event severity.

    Args:
        line (str): A single log line to parse.
        line_number (int): The line number in the source file.
        source_file (str): Path to the source log file.

    Returns:
        LogEntry: A fully populated LogEntry object.
    """
    entry = LogEntry(line, line_number, source_file)

    # Skip empty lines
    if not line.strip():
        return None

    # Extract metadata
    entry.timestamp = extract_timestamp(line)
    entry.ip_address = extract_ip_address(line)
    entry.username = extract_username(line)

    # Classify the log entry
    severity, event_type, is_suspicious, details = classify_log_entry(line)
    entry.severity = severity
    entry.event_type = event_type
    entry.is_suspicious = is_suspicious
    entry.details = details

    return entry


def parse_log_file(filepath):
    """
    Parse an entire log file and return a list of LogEntry objects.

    Handles file reading errors gracefully and reports any issues
    encountered during parsing.

    Args:
        filepath (str): Path to the log file to parse.

    Returns:
        list: A list of LogEntry objects, one per valid log line.

    Raises:
        FileNotFoundError: If the specified file does not exist.
        PermissionError: If the file cannot be read due to permissions.
    """
    entries = []
    filepath = os.path.abspath(filepath)

    # Validate the file exists
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Log file not found: {filepath}")

    # Validate the file extension
    valid_extensions = {".log", ".txt"}
    _, ext = os.path.splitext(filepath)
    if ext.lower() not in valid_extensions:
        raise ValueError(
            f"Invalid file type '{ext}'. "
            f"Supported types: {', '.join(valid_extensions)}"
        )

    # Validate it's actually a file (not a directory)
    if not os.path.isfile(filepath):
        raise ValueError(f"Path is not a file: {filepath}")

    print(f"  [*] Parsing: {os.path.basename(filepath)}")

    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line_number, line in enumerate(f, start=1):
                entry = parse_line(line, line_number, filepath)
                if entry is not None:
                    entries.append(entry)
    except PermissionError:
        raise PermissionError(f"Permission denied: {filepath}")
    except UnicodeDecodeError:
        raise ValueError(f"Unable to decode file (not UTF-8): {filepath}")

    print(f"  [+] Parsed {len(entries)} log entries from {os.path.basename(filepath)}")
    return entries


def parse_multiple_files(file_paths):
    """
    Parse multiple log files and return combined results.

    Processes each file independently and combines all entries.
    Files that fail to parse are reported but do not stop processing
    of remaining files.

    Args:
        file_paths (list): List of file paths to parse.

    Returns:
        tuple: (all_entries, errors)
            - all_entries (list): Combined list of LogEntry objects
            - errors (list): List of (filepath, error_message) tuples
    """
    all_entries = []
    errors = []

    for filepath in file_paths:
        try:
            entries = parse_log_file(filepath)
            all_entries.extend(entries)
        except (FileNotFoundError, PermissionError, ValueError) as e:
            error_msg = str(e)
            errors.append((filepath, error_msg))
            print(f"  [!] Error processing {filepath}: {error_msg}")

    return all_entries, errors


def detect_brute_force(entries, threshold=5):
    """
    Detect potential brute force attacks by identifying IPs with
    multiple failed login attempts.

    Args:
        entries (list): List of LogEntry objects to analyze.
        threshold (int): Minimum number of failed logins from the same IP
                         to flag as a brute force attempt. Default is 5.

    Returns:
        dict: Dictionary mapping IP addresses to their failed login counts,
              only including IPs that exceed the threshold.
    """
    ip_fail_counts = {}

    for entry in entries:
        if entry.event_type == "failed_login" and entry.ip_address:
            ip_fail_counts[entry.ip_address] = (
                ip_fail_counts.get(entry.ip_address, 0) + 1
            )

    # Filter to only IPs exceeding the threshold
    brute_force_ips = {
        ip: count
        for ip, count in ip_fail_counts.items()
        if count >= threshold
    }

    return brute_force_ips

# Security Log Analyzer & Alert Automation

> A professional Python + Flask web application that automatically parses security log files, detects threats, categorizes events by severity, and generates downloadable CSV reports.

---

## Project Overview

**Security Log Analyzer** is a beginner-friendly yet professional cybersecurity tool that reads `.log` and `.txt` files, identifies suspicious activity using regular expressions, and presents a clean, interactive dashboard with threat intelligence.

Built entirely with **Python standard libraries** for the core logic, plus **Flask** for the web interface and **Bootstrap 5** for a modern dark-themed UI.

---

## Features

- **File Upload** — Upload one or more `.log` / `.txt` files via a drag-and-drop interface.
- **Threat Detection via Regex:**
  - Failed login attempts (SSH, web, app logins)
  - Brute force attack detection (5+ failed logins from same IP)
  - Unauthorized access / 403 Forbidden
  - Privilege escalation attempts
  - Critical events (malware, rootkit, DDoS, data breach)
  - Error events (crashes, timeouts, exceptions)
  - Warnings (rate limits, expired certs, suspicious traffic)
- **Severity Categorization:** CRITICAL / ERROR / WARNING / INFO
- **Interactive Dashboard:**
  - KPI cards (Total Logs, Failed Logins, Warnings, Critical Alerts, Suspicious Events)
  - Severity breakdown with animated progress bars
  - Top 5 suspicious IP addresses with brute force flags
  - Full suspicious events table
- **Brute Force Banners** — Prominent alerts for detected brute force IPs
- **CSV Export** — Download detailed + summary CSV reports
- **Suspicious Events Log** — Saved to `reports/suspicious_events.log`
- **PEP8 Compliant** — Fully documented with docstrings and comments

---

## Folder Structure

```
security-log-analyzer/
│── analyzer.py           # Flask web application (routes + entry point)
│── parser.py             # Log parsing engine (regex detection)
│── report_generator.py   # Statistics, CSV export, suspicious log writer
│── sample_logs/
│   └── sample.log        # Sample log file for testing
│── reports/              # Generated CSV reports and suspicious_events.log
│── templates/
│   ├── base.html         # Base layout (Bootstrap 5 + dark theme)
│   ├── index.html        # Upload homepage
│   ├── dashboard.html    # Analysis results dashboard
│   └── 404.html          # Error page
│── uploads/              # Temporary uploaded files (auto-created)
│── requirements.txt      # Python dependencies (Flask only)
│── README.md
│── .gitignore
│── LICENSE
```

---

## Installation

### Prerequisites
- Python 3.8 or higher
- pip

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/NehaShekhawat30/security-log-analyzer.git
cd security-log-analyzer

# 2. (Optional) Create and activate a virtual environment
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the Flask application
python analyzer.py
```

Then open your browser at: **http://127.0.0.1:5000**

---

## Usage

1. Open the web app in your browser.
2. Click **"Drop your log files here"** or drag and drop `.log` / `.txt` files.
3. Click **"Analyze Files"** to start the analysis.
4. View the dashboard with:
   - KPI summary cards
   - Severity breakdown bars
   - Top suspicious IPs
   - Suspicious events table
5. Download the **Detailed** or **Summary** CSV reports using the download buttons.
6. Check `reports/suspicious_events.log` for a structured text log of all suspicious events.

---

## Sample Output

### Console (when running analyzer.py)
```
=======================================================
  Security Log Analyzer - Flask Web Application
  Running at: http://127.0.0.1:5000
=======================================================
  [*] Parsing: sample.log
  [+] Parsed 68 log entries from sample.log
  [+] Detailed report saved: reports/security_report_20240115_080000_details.csv
  [+] Summary report saved : reports/security_report_20240115_080000_summary.csv
  [+] Suspicious events log: reports/suspicious_events.log
      (42 suspicious events recorded)
```

### Dashboard KPIs (from sample.log)
| Metric              | Value |
|---------------------|-------|
| Total Log Entries   | 68    |
| Failed Logins       | 33    |
| Warning Events      | 6     |
| Critical Alerts     | 5     |
| Suspicious Events   | 42    |
| Unique IPs          | 12    |

### Top Suspicious IPs
| Rank | IP Address     | Failed Logins | Status       |
|------|----------------|---------------|--------------|
| 1    | 198.51.100.23  | 8             | BRUTE FORCE  |
| 2    | 185.234.218.70 | 6             | BRUTE FORCE  |
| 3    | 45.33.32.156   | 5             | BRUTE FORCE  |
| 4    | 203.0.113.99   | 6             | BRUTE FORCE  |
| 5    | 203.0.113.200  | 5             | BRUTE FORCE  |

---

## Tests and CI

Run the parser and incident-correlation regression suites locally:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs this test suite on pushes and pull requests targeting `main`.

## Security Notes

- Flask uses a cryptographically random secret when `SECRET_KEY` is not supplied. Set a stable, private `SECRET_KEY` in the deployment environment if sessions must survive restarts.
- Uploaded filenames are normalized with Werkzeug's `secure_filename` and prefixed with a random identifier to avoid path manipulation and collisions.
- This is a portfolio/demo application. Add authentication, authorization, CSRF protection, upload malware scanning, retention limits, and production-grade session configuration before exposing it to untrusted users.

---

## Future Improvements

- [ ] **Real-time log tailing** — Stream live logs via WebSockets
- [ ] **Email/Slack alerts** — Send notifications on CRITICAL events
- [ ] **GeoIP lookup** — Map suspicious IPs to countries on a world map
- [ ] **Database storage** — Persist analysis history with SQLite/PostgreSQL
- [ ] **Authentication** — Login system to protect the dashboard
- [ ] **Log format presets** — Auto-detect Apache, Nginx, syslog, JSON formats
- [ ] **Scheduled analysis** — Automatically re-analyze log directories on a cron
- [ ] **Threat Intelligence API** — Cross-reference IPs against AbuseIPDB or VirusTotal
- [ ] **Export to PDF** — Generate PDF security reports
- [ ] **Dark/Light theme toggle** — User-customizable UI theme

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## Author

Built as a professional cybersecurity portfolio project.  
Follows PEP8 coding standards. Uses only Python standard library for core logic.

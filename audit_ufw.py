import csv
import re
from pathlib import Path

APPROVED_INBOUND_PORTS = set()

def evaluate_ufw(raw_text: str, approved_ports=None):
    if approved_ports is None:
        approved_ports = APPROVED_INBOUND_PORTS

    findings = []
    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]

    status_line = next((l for l in lines if l.startswith("Status:")), "")
    if "active" not in status_line.lower():
        findings.append({
            "Control_ID": "SC-7",
            "Check_Name": "Host Firewall Enabled",
            "Status": "FAIL",
            "Severity": "High",
            "Evidence": status_line or "Status missing",
            "Remediation": "Enable UFW via 'sudo ufw enable'."
        })

    default_line = next((l for l in lines if l.startswith("Default:")), "")
    if "deny (incoming)" not in default_line.lower() and "reject (incoming)" not in default_line.lower():
        findings.append({
            "Control_ID": "SC-7",
            "Check_Name": "Default Inbound Deny Policy",
            "Status": "FAIL",
            "Severity": "High",
            "Evidence": default_line or "Default policy missing",
            "Remediation": "Set default inbound deny via 'sudo ufw default deny incoming'."
        })

    logging_line = next((l for l in lines if l.startswith("Logging:")), "")
    if not logging_line.lower().startswith("logging: on"):
        findings.append({
            "Control_ID": "AU-2",
            "Check_Name": "Firewall Event Logging",
            "Status": "FAIL",
            "Severity": "Medium",
            "Evidence": logging_line or "Logging status missing",
            "Remediation": "Enable UFW logging via 'sudo ufw logging on'."
        })

    in_rules = False
    for line in lines:
        if line.startswith("--"):
            in_rules = True
            continue
        if in_rules and "ALLOW IN" in line:
            port_token = line.split()[0]
            if port_token not in approved_ports:
                findings.append({
                    "Control_ID": "CM-7 / SC-7",
                    "Check_Name": f"Unauthorized Inbound Rule ({port_token})",
                    "Status": "FAIL",
                    "Severity": "Medium",
                    "Evidence": re.sub(r"\s+", " ", line),
                    "Remediation": f"Remove unapproved rule ('sudo ufw delete allow {port_token}') or document PPSM exception."
                })

    return findings

def export_poam(findings, csv_path="poam_ufw_findings.csv"):
    fieldnames = ["Control_ID", "Check_Name", "Status", "Severity", "Evidence", "Remediation"]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)

if __name__ == "__main__":
    telemetry = Path("ufw_telemetry.txt").read_text(encoding="utf-8")
    results = evaluate_ufw(telemetry)
    export_poam(results)
    print(f"[+] Audit complete: {len(results)} POA&M finding(s) exported to poam_ufw_findings.csv")

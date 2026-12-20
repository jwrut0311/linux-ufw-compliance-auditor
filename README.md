```

---

## Quick Start

### 1. Collect Host UFW Telemetry
```bash
chmod +x collect_ufw.sh
./collect_ufw.sh
```

### 2. Run the Compliance Audit
```bash
python3 audit_ufw.py
```

### 3. Run the `pytest` Suite
```bash
PYTHONPATH=. python3 -m pytest -v
```

---

## POA&M CSV Output Schema

Non-compliant findings are exported in a Plan of Action & Milestones (POA&M) format for GRC tracking and remediation workflows:

* **Finding ID / Rule Identifier**
* **NIST SP 800-53 Control (`SC-7`, `CM-7`, `AU-2`)**
* **Observed Configuration / Weakness Description**
* **Risk Severity**
* **Recommended Remediation Action**

---

## Author

**Jeremy W. Rutledge** — Junior ISSO / GRC & Security Control Assessment Portfolio (`jwrut0311`)

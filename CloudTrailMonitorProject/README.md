# ! CloudTrail Monitor Project

A Python-based cloud log analysis tool that parses AWS CloudTrail logs and detects high-risk security activity.

---

# ! Overview

This project analyzes AWS CloudTrail logs to identify suspicious behavior and security risks such as:

- Root account usage without MFA
- High-volume API activity
- Repeated API error patterns
- Potential reconnaissance / enumeration behavior

Instead of outputting raw logs, the system aggregates events into session-based findings with severity levels, risk scores, and behavioral classifications.

---

# ! Features

-  Root account detection
-  MFA enforcement checks
-  Event aggregation (reduces noise)
-  Risk scoring (0–100)
-  Behavior classification:
  - Privileged access misuse
  - Possible reconnaissance activity
  - Automated API enumeration
-  Clean, SOC-style output reports

---

# ! Example Output

CRITICAL | Root Without MFA | Risk Score: 100/100
User: arn:aws:iam::123456789012:root
IP: 203.0.113.10
Event Count: 33
Behavior:

Privileged access misuse
Possible reconnaissance activity
Automated API enumeration pattern

---

# ! Project Structure
.
├── main.py
├── README.md
├── requirements.txt
├── .gitignore
├── sample_logs/
└── screenshots/ (optional)

---

# ! How to Run

1. Create a folder called `logs/`
2. Place CloudTrail `.json` files inside it
Example:
logs/
file1.json
file2.json

3. Run
!BASH
python main.py

4. Output
output/
    findings.json
    summary.txt
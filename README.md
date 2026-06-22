# Project ARGUS

## Overview

Project ARGUS (Advanced Real-time Guardian and Unified Sentinel) is a Python-based cybersecurity monitoring and investigation platform designed for learning security operations, detection engineering, and log analysis.

ARGUS analyzes security events from both Linux and Windows environments, identifies suspicious activity, assigns risk scores, maps detections to the MITRE ATT&CK framework, and generates investigation reports.

This project was created as a hands-on learning platform to develop SOC analyst, incident response, and cybersecurity investigation skills.

---

## Screenshots

### Linux Authentication Monitoring

ARGUS analyzes Linux authentication logs to identify failed login attempts, successful logins, targeted accounts, suspicious activity, risk scores, and severity levels. The report highlights potential brute-force attacks and provides investigation context for security analysts.


<img width="484" height="1006" alt="image" src="https://github.com/user-attachments/assets/d2b3f4d7-7729-4e9f-ae1d-7d321182097a" />

---

### Windows Security Event Monitoring

ARGUS analyzes Windows security events, including failed logons (Event ID 4625), successful logons (Event ID 4624), and discovery commands commonly used by attackers. Detections are mapped to the MITRE ATT&CK framework and assigned a risk score and severity level.

<img width="406" height="277" alt="image" src="https://github.com/user-attachments/assets/2e60ea2e-ddb5-42e2-9c1d-467c4859f68e" />

## Project Structure

```text
Project-Argus/
├── argus.py
├── argus_windows_v1.py
├── docs/
├── logs/
├── reports/
└── devices.txt
```

### Key Components

* **argus.py** – Linux authentication monitoring and investigation engine
* **argus_windows_v1.py** – Windows security event monitoring and detection engine
* **docs/** – Project documentation, milestones, and future detection ideas
* **logs/** – Sample Linux and Windows log files used for testing
* **reports/** – Generated investigation reports
* **devices.txt** – Device inventory used for known device identification

## Current Features

### Linux Monitoring

* Failed login detection
* Successful login tracking
* Device inventory tracking
* Internal vs External IP classification
* Risk scoring engine
* Severity classification
* Investigation report generation

### Windows Monitoring

* Event ID 4624 (Successful Logon) detection
* Event ID 4625 (Failed Logon) detection
* Discovery command detection:

  * whoami
  * net user
  * systeminfo
* MITRE ATT&CK mapping
* Windows risk scoring
* Windows severity classification

---

## MITRE ATT&CK Coverage

| Technique | Description                  |
| --------- | ---------------------------- |
| T1087     | Account Discovery            |
| T1082     | System Information Discovery |

---

## Technologies Used

* Python
* Linux
* Windows Event Logs
* MITRE ATT&CK Framework
* Security Monitoring
* Log Analysis

---

## Future Roadmap

* Username extraction from Windows events
* Additional Windows Event ID support
* New user detection
* Administrator group change detection
* MITRE ATT&CK reference links
* Investigation Review Agent
* Expanded Windows and Linux detections

---

## Purpose

ARGUS is not intended to replace enterprise SIEM platforms.

The goal of the project is to:

* Learn cybersecurity concepts
* Practice detection engineering
* Develop SOC analyst skills
* Build practical security monitoring experience
* Demonstrate cybersecurity knowledge through hands-on projects

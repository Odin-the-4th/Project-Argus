# Project ARGUS

## Overview

Project ARGUS (Advanced Real-time Guardian and Unified Sentinel) is a Python-based cybersecurity monitoring and investigation platform designed for learning security operations, detection engineering, and log analysis.

ARGUS analyzes security events from both Linux and Windows environments, identifies suspicious activity, assigns risk scores, maps detections to the MITRE ATT&CK framework, and generates investigation reports.

This project was created as a hands-on learning platform to develop SOC analyst, incident response, and cybersecurity investigation skills.

---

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

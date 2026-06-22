# Project Argus - Detection Roadmap

## Account Discovery (T1087)

Commands:

* whoami
* net user
* net localgroup
* query user
* Get-LocalUser

Learn:

* Users
* Groups
* Privileges

---

## System Discovery (T1082)

Commands:

* systeminfo
* tasklist /v
* Get-Service
* wmic product get name,version

Learn:

* OS Information
* Running Processes
* Installed Software
* Services

---

## Network Discovery (T1016, T1049)

Commands:

* ipconfig /all
* netstat -ano
* arp -a
* route print

Learn:

* IP Addresses
* Active Connections
* Network Neighbors
* Routing

---

## Security Software Discovery (T1518.001)

Commands:

* Get-WmiObject -Namespace "root\SecurityCenter2" -Query "SELECT * FROM AntivirusProduct"

Learn:

* Antivirus
* EDR
* Security Tools

---

## PowerShell Activity

Commands:

* powershell.exe
* Get-Process
* Get-Service
* Get-ChildItem

Learn:

* PowerShell Usage
* Script Execution
* Administration Activity

---

## Account Creation (T1136)

Commands:

* net user username password /add
* New-LocalUser

Learn:

* User Creation
* New Accounts

---

## Privilege Escalation (T1098)

Commands:

* net localgroup administrators username /add
* Add-LocalGroupMember

Learn:

* Admin Rights
* Group Membership

---

## Persistence

Commands:

* schtasks
* reg add
* sc create

Learn:

* Scheduled Tasks
* Registry Persistence
* Services

---

## File Discovery

Commands:

* dir
* tree
* type
* Get-ChildItem
* Get-Content

Learn:

* Files
* Folders
* Sensitive Data

---

## Argus Future Detections

* Failed Login Detection
* Successful Login Detection
* Username Tracking
* Windows Event ID 4624
* Windows Event ID 4625
* New User Detection
* New Admin Detection
* Discovery Command Detection
* PowerShell Detection
* Persistence Detection
* Investigation Review Agent

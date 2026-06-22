# =========================
# PROJECT ARGUS
# Security Log Analyzer
# =========================


# =========================
# IMPORTS
# =========================

from datetime import datetime
import ipaddress


# =========================
# FUNCTIONS
# =========================

def classify_ip(ip):
    """
    Determine whether an IP address is Internal or External.
    """

    if ipaddress.ip_address(ip).is_private:
        return "Internal"
    else:
        return "External"


# =========================
# COLORS
# =========================

RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
BLUE = "\033[94m"
RESET = "\033[0m"


# =========================
# SEVERITY CALCULATION
# =========================


def load_device_inventory():

    inventory = {}

    with open("devices.txt", "r") as file:

        current_ip = None

        for line in file:

            line = line.strip()

            if line.startswith("IP="):
                current_ip = line.replace("IP=", "")

            elif line.startswith("NAME="):

                device_name = line.replace(
                    "NAME=",
                    ""
                )

                inventory[current_ip] = device_name

    return inventory

# =========================
# VARIABLES
# =========================

device_inventory = load_device_inventory()

failed_logins = 0
failed_ips = {}
failed_users = {}
failed_ip_accounts = {}
failed_timestamps = []

first_attack = ""
last_attack = ""

risk_score = 0
risk_reasons = []

attack_window = 0

assessment = "Normal Activity"

successful_logins = 0
successful_ips = {}


# =========================
# LOG PARSING
# =========================


with open("logs/auth.log", "r") as file:
    for line in file:

        # =========================
        # FAILED LOGIN DETECTION
        # =========================

        if "Failed password" in line:

            failed_logins += 1

            timestamp = line.split()[2]

            failed_timestamps.append(
               timestamp
            )

            ip = line.split()[-1]

            username = line.split()[6]

            if ip not in failed_ip_accounts:
                failed_ip_accounts[ip] = []

            failed_ip_accounts[ip].append(
                username
            )

            if username in failed_users:
                failed_users[username] += 1
            else:
                failed_users[username] = 1

            if ip in failed_ips:
                failed_ips[ip] += 1
            else:
                failed_ips[ip] = 1

        # =========================
        # SUCCESSFUL LOGIN DETECTION
        # =========================

        if "Accepted password" in line:

            successful_logins += 1

            ip = line.split()[8]

            if ip in successful_ips:
                successful_ips[ip] += 1
            else:
                successful_ips[ip] = 1


if failed_timestamps:

    first_attack = failed_timestamps[0]

    last_attack = failed_timestamps[-1]

    attack_window = (
        int(last_attack.split(":")[2])
        -
        int(first_attack.split(":")[2])
    )

if failed_timestamps:

    first_attack = failed_timestamps[0]

    last_attack = failed_timestamps[-1]

    attack_window = (
        int(last_attack.split(":")[2])
        -
        int(first_attack.split(":")[2])
    )

    if (
        failed_logins >= 3
        and
        attack_window <= 30
    ):

        assessment = (
            "POSSIBLE BRUTE FORCE"
        )

# =========================
# RISK SCORE
# =========================

if assessment == "POSSIBLE BRUTE FORCE":
    risk_score += 25
    risk_reasons.append(
        "Possible Brute Force"
    )

if attack_window <= 30:
    risk_score += 20
    risk_reasons.append(
        "Fast Attack Window"
    )

if "root" in failed_users:
    risk_score += 20
    risk_reasons.append(
        "Root Account Targeted"
    )

if "admin" in failed_users:
    risk_score += 15
    risk_reasons.append(
        "Admin Account Targeted"
    )

for ip in failed_ips:

    if ip not in device_inventory:

        risk_score += 20

        risk_reasons.append(
            f"Unknown Device ({ip})"
        )

# CAP SCORE AT 100

if risk_score > 100:
    risk_score = 100

# =========================
# RECOMMENDATIONS
# =========================

recommendations = []

if failed_logins >= 8:
    recommendations.append(
        "Review authentication logs"
    )


# =========================
# SEVERITY CALCULATION
# =========================

if risk_score >= 80:
    severity = "CRITICAL"

elif risk_score >= 60:
    severity = "HIGH"

elif risk_score >= 30:
    severity = "MEDIUM"

else:
    severity = "LOW"


# =========================
# REPORT GENERATION
# =========================

print("===== ARGUS REPORT =====")
print()

if severity == "CRITICAL":
    severity_color = RED

elif severity == "HIGH":
    severity_color = RED

elif severity == "MEDIUM":
    severity_color = YELLOW

else:
    severity_color = GREEN

print(
    f"Severity: {severity_color}{severity}{RESET}"
)

print()

print()

print(f"Failed Login Attempts: {failed_logins}")
print()

print(f"Successful Login Attempts: {successful_logins}")
print()

print("Failed Login IPs:")


for ip, count in failed_ips.items():

    classification = classify_ip(ip)

    device_name = device_inventory.get(
        ip,
        "Unknown"
    )

    if device_name == "Unknown":
        known_device = "NO"
    else:
        known_device = "YES"

    if classification == "Internal":
        class_color = BLUE
    else:
        class_color = RED

    print(
        f"{ip}: {count} "
        f"({class_color}{classification}{RESET})"
    )

    print(
        f"    Device: {device_name}"
    )

    if known_device == "YES":
        device_color = GREEN
    else:
        device_color = RED

    print(
        f"    Known Device: "
        f"{device_color}{known_device}{RESET}"
    )

print()

print()

print("Targeted Accounts:")

print("Accounts Targeted By IP:")
print()

for ip, accounts in failed_ip_accounts.items():

    print(f"{ip}:")

    for account in accounts:

        print(f"    {account}")

    print()

for username, count in failed_users.items():

    print(
        f"{username}: {count}"
    )

print()

print()

print("Attack Timeline:")

print(
    f"First Attempt: {first_attack}"
)

print(
    f"Last Attempt: {last_attack}"
)

print(
    f"Attack Window: {attack_window} seconds"
)

if assessment == "POSSIBLE BRUTE FORCE":
    assessment_color = RED
else:
    assessment_color = GREEN

print(
    f"Assessment: "
    f"{assessment_color}{assessment}{RESET}"
)

print(
    f"Risk Score: {risk_score}/100"
)

print()

print("Risk Factors:")

for reason in risk_reasons:

    print(
        f" - {reason}"
    )

print()

print("Successful Login IPs:")

for ip, count in successful_ips.items():

    classification = classify_ip(ip)

    device_name = device_inventory.get(
        ip,
        "Unknown"
    )

    if device_name == "Unknown":
        known_device = "NO"
    else:
        known_device = "YES"

    if classification == "Internal":
        class_color = BLUE
    else:
        class_color = RED

    print(
        f"{ip}: {count} "
        f"({class_color}{classification}{RESET})"
    )
    
    print(
        f"    Device: {device_name}"
    )

    if known_device == "YES":
        device_color = GREEN
    else:
        device_color = RED

    print(
        f"    Known Device: "
        f"{device_color}{known_device}{RESET}"
    )

    

# =========================
# TOP OFFENDING IP
# =========================

if failed_ips:

    top_ip = max(
        failed_ips,
        key=failed_ips.get
    )

    print()
    print("Top Offending IP:")
    print(top_ip)

    print()
    print("Attempts:")
    print(failed_ips[top_ip])


# =========================
# STATUS CHECK
# =========================

if failed_logins > 0:
    print("\nStatus: WARNING")
else:
    print("\nStatus: CLEAN")

# =========================
# REPORT SAVING
# =========================

timestamp = datetime.now().strftime(
    "%Y-%m-%d_%H-%M-%S"
)

report_filename = (
    f"reports/report_{timestamp}.txt"
)

with open(
    report_filename,
    "w"
) as report_file:

    report_file.write(
        "===== ARGUS REPORT =====\n\n"
    )

    report_file.write(
        f"Severity: {severity}\n\n"
    )

    report_file.write(
        f"Failed Login Attempts: "
        f"{failed_logins}\n\n"
    )

    report_file.write(
        f"Successful Login Attempts: "
        f"{successful_logins}\n\n"
    )

    report_file.write(
        "Failed Login IPs:\n"
    )

    for ip, count in failed_ips.items():

        classification = classify_ip(ip)

        report_file.write(
            f"{ip}: {count} "
            f"({classification})\n"
        )

    report_file.write("\n")

    report_file.write(
        "Successful Login IPs:\n"
    )

    for ip, count in successful_ips.items():

        classification = classify_ip(ip)

        device_name = device_inventory.get(
            ip,
            "Unknown"
        )

        if device_name == "Unknown":
            known_device = "NO"
        else:
            known_device = "YES"

        report_file.write(
            f"{ip}: {count} "
            f"({classification})\n"
        )

        report_file.write(
            f"    Device: "
            f"{device_name}\n"
        )

        report_file.write(
            f"    Known Device: "
            f"{known_device}\n"
        )

    if failed_ips:

        report_file.write(
            "\nTop Offending IP:\n"
        )

        report_file.write(
            f"{top_ip}\n"
        )

        report_file.write(
            "\nAttempts:\n"
        )

        report_file.write(
            f"{failed_ips[top_ip]}\n"
        )

    if failed_logins > 0:

        report_file.write(
            "\nStatus: WARNING\n"
        )

    else:

        report_file.write(
            "\nStatus: CLEAN\n"
        )

# =========================
# SAVE CONFIRMATION
# =========================

print(
    f"\nReport saved to: "
    f"{report_filename}"
)



print()
print("===== WINDOWS DETECTION REPORT =====")

failed_4625 = 0
successful_4624 = 0

discovery_commands = []

with open(
    "logs/windows/windows_lab.log",
    "r"
) as file:

    for line in file:

        line = line.strip()

        if "EVENT=4625" in line:
            failed_4625 += 1

        if "EVENT=4624" in line:
            successful_4624 += 1

        if "CMD=whoami" in line:
            discovery_commands.append(
                "whoami"
            )

        if "CMD=net user" in line:
            discovery_commands.append(
                "net user"
            )

        if "CMD=systeminfo" in line:
            discovery_commands.append(
                "systeminfo"
            )

print()
print(
    f"Failed Logins (4625): "
    f"{failed_4625}"
)

print(
    f"Successful Logins (4624): "
    f"{successful_4624}"
)

print()


windows_risk_score = 0

windows_risk_score += (
    failed_4625 * 10
)

windows_risk_score += (
    len(discovery_commands) * 5
)

if windows_risk_score >= 80:

    windows_severity = "CRITICAL"

elif windows_risk_score >= 60:

    windows_severity = "HIGH"

elif windows_risk_score >= 30:

    windows_severity = "MEDIUM"

else:

    windows_severity = "LOW"

print("Discovery Commands:")

for command in discovery_commands:

    print(f" - {command}")

print()
print("MITRE ATT&CK Mapping:")

if "whoami" in discovery_commands:
    print(
        " - T1087 Account Discovery"
    )

if "net user" in discovery_commands:
    print(
        " - T1087 Account Discovery"
    )

if "systeminfo" in discovery_commands:
    print(
        " - T1082 System Information Discovery"
    )


print()

print(
    f"Windows Risk Score: "
    f"{windows_risk_score}"
)

if windows_severity == "CRITICAL":

    severity_color = RED

elif windows_severity == "HIGH":

    severity_color = YELLOW

elif windows_severity == "MEDIUM":

    severity_color = BLUE

else:

    severity_color = GREEN

print(
    f"Windows Severity: "
    f"{severity_color}"
    f"{windows_severity}"
    f"{RESET}"
)

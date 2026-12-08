"""Génère data/sample_alerts.json : alertes de démonstration au format Wazuh.

Remplace-les par de vraies alertes exportées de ton lab
(/var/ossec/logs/alerts/alerts.json) dès que possible.
"""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

TZ = timezone(timedelta(hours=1))
START = datetime(2026, 12, 8, 9, 0, tzinfo=TZ)


def ts(offset_s: int) -> str:
    return (START + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0100"


def alert(i, offset, rule_id, level, desc, groups, agent, mitre=None, data=None):
    rule = {"id": rule_id, "level": level, "description": desc, "groups": groups}
    if mitre:
        rule["mitre"] = mitre
    return {
        "id": f"1733650{i:05d}.{1000 + i}",
        "timestamp": ts(offset),
        "rule": rule,
        "agent": {"id": agent[0], "name": agent[1], "ip": agent[2]},
        "manager": {"name": "wazuh-manager"},
        "data": data or {},
        "location": "/var/log/auth.log",
    }


def main() -> None:
    random.seed(7)
    web = ("001", "srv-portail-patients", "10.10.20.10")
    dc = ("002", "dc01", "10.10.10.5")
    files = ("003", "srv-dossiers-patients", "10.10.10.20")
    alerts, i = [], 0

    # 1. Force brute SSH depuis une IP externe (corrélée en un seul incident)
    for k in range(12):
        i += 1
        alerts.append(alert(i, k * 4, "5760", 5, "sshd: authentication failed.",
                            ["syslog", "sshd", "authentication_failed"], web,
                            {"id": ["T1110.001"], "tactic": ["Credential Access"],
                             "technique": ["Password Guessing"]},
                            {"srcip": "185.220.101.47", "srcport": str(40000 + k), "dstuser": "root"}))
    i += 1
    alerts.append(alert(i, 50, "5763", 10, "sshd: brute force trying to get access to the system. "
                        "Authentication failed.", ["syslog", "sshd", "authentication_failures"], web,
                        {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
                        {"srcip": "185.220.101.47", "dstuser": "root"}))

    # 2. Tentatives d'injection SQL sur le portail
    for k in range(3):
        i += 1
        alerts.append(alert(i, 300 + k * 20, "31103", 7, "SQL injection attempt.",
                            ["web", "accesslog", "attack", "sql_injection"], web,
                            {"id": ["T1190"], "tactic": ["Initial Access"],
                             "technique": ["Exploit Public-Facing Application"]},
                            {"srcip": "45.155.205.233", "url": "/patients?id=1' OR '1'='1", "id": "200"}))

    # 3. Échecs d'ouverture de session Windows sur le contrôleur de domaine (réseau interne)
    for k in range(4):
        i += 1
        alerts.append(alert(i, 600 + k * 30, "60122", 5, "Logon Failure - Unknown user or bad password",
                            ["windows", "windows_security", "authentication_failed"], dc,
                            {"id": ["T1078", "T1531"], "tactic": ["Defense Evasion", "Impact"],
                             "technique": ["Valid Accounts", "Account Access Removal"]},
                            {"win": {"eventdata": {"ipAddress": "10.10.30.44",
                                                   "targetUserName": "adm.backup"}}}))

    # 4. Modification de fichier sur le serveur de dossiers patients (FIM)
    i += 1
    alerts.append(alert(i, 900, "550", 7, "Integrity checksum changed.", ["ossec", "syscheck"], files,
                        {"id": ["T1565.001"], "tactic": ["Impact"],
                         "technique": ["Stored Data Manipulation"]},
                        {}))

    # 5. Bruit : sudo légitime (faible gravité)
    i += 1
    alerts.append(alert(i, 1000, "5402", 3, "Successful sudo to ROOT executed.",
                        ["syslog", "sudo"], web,
                        {"id": ["T1548.003"], "tactic": ["Privilege Escalation", "Defense Evasion"],
                         "technique": ["Sudo and Sudo Caching"]},
                        {"dstuser": "root", "srcuser": "deploy"}))

    out = Path(__file__).resolve().parent.parent / "data" / "sample_alerts.json"
    out.write_text(json.dumps(alerts, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{len(alerts)} alertes écrites dans {out}")


if __name__ == "__main__":
    main()

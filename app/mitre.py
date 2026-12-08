"""Extraction du contexte MITRE ATT&CK depuis une alerte Wazuh."""

# Utilisé seulement quand la règle Wazuh ne porte pas de bloc "mitre"
GROUP_FALLBACK = {
    "authentication_failed": ("T1110", "Brute Force", "Credential Access"),
    "authentication_failures": ("T1110", "Brute Force", "Credential Access"),
    "sql_injection": ("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "web_scan": ("T1595", "Active Scanning", "Reconnaissance"),
    "syscheck": ("T1565.001", "Stored Data Manipulation", "Impact"),
}


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


def extract_mitre(alert: dict) -> dict:
    rule = alert.get("rule", {}) or {}
    mitre = rule.get("mitre", {}) or {}
    result = {
        "technique_ids": _as_list(mitre.get("id")),
        "techniques": _as_list(mitre.get("technique")),
        "tactics": _as_list(mitre.get("tactic")),
        "source": "wazuh_rule",
    }
    if result["technique_ids"]:
        return result

    for group in _as_list(rule.get("groups")):
        if group in GROUP_FALLBACK:
            tid, name, tactic = GROUP_FALLBACK[group]
            return {"technique_ids": [tid], "techniques": [name], "tactics": [tactic],
                    "source": "group_fallback"}
    result["source"] = "none"
    return result

"""Rejoue un fichier d'alertes Wazuh vers l'API.

Usage :
  python scripts/replay_alerts.py data/sample_alerts.json
  python scripts/replay_alerts.py /var/ossec/logs/alerts/alerts.json   # format JSON Lines
Variables : API_URL (défaut http://localhost:8000), INGEST_TOKEN (obligatoire).
"""
import json
import os
import sys
import urllib.request


def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as handle:
        text = handle.read().strip()
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]  # JSON Lines


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    token = os.environ.get("INGEST_TOKEN")
    if not token:
        sys.exit("Définis INGEST_TOKEN (même valeur que dans .env)")
    url = os.environ.get("API_URL", "http://localhost:8000").rstrip("/") + "/ingest/wazuh"
    alerts = load(sys.argv[1])
    for start in range(0, len(alerts), 200):
        batch = alerts[start:start + 200]
        request = urllib.request.Request(url, data=json.dumps(batch).encode(), method="POST",
                                         headers={"Content-Type": "application/json",
                                                  "X-Ingest-Token": token})
        with urllib.request.urlopen(request, timeout=30) as response:  # nosemgrep  # URL fixée par la configuration
            print(json.loads(response.read()))


if __name__ == "__main__":
    main()

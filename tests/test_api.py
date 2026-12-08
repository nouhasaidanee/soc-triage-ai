"""Tests de bout en bout de l'API (SQLite + corrélation en mémoire)."""
import json
import os
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

ROOT = Path(__file__).resolve().parent.parent
INGEST = "i" * 32
ADMIN_PWD = "Admin-Passw0rd-Test"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("JWT_SECRET", "s" * 48)
    monkeypatch.setenv("INGEST_TOKEN", INGEST)
    monkeypatch.setenv("ADMIN_PASSWORD", ADMIN_PWD)
    monkeypatch.setenv("SHUFFLE_WEBHOOK_URL", "")
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "none.joblib"))
    monkeypatch.setenv("ASSET_CRITICALITY", json.dumps({"srv-portail-patients": 3}))

    import importlib

    import app.config
    import app.main
    importlib.reload(app.config)
    importlib.reload(app.main)
    from fastapi.testclient import TestClient
    with TestClient(app.main.app) as test_client:
        yield test_client


def _login(client, username="admin", password=ADMIN_PWD):
    r = client.post("/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _ingest(client, alerts):
    return client.post("/ingest/wazuh", json=alerts, headers={"X-Ingest-Token": INGEST})


def _samples():
    return json.loads((ROOT / "data" / "sample_alerts.json").read_text(encoding="utf-8"))


def test_ingest_requires_token(client):
    assert client.post("/ingest/wazuh", json={}).status_code == 401
    assert client.post("/ingest/wazuh", json={}, headers={"X-Ingest-Token": "bad"}).status_code == 401


def test_incidents_require_auth(client):
    assert client.get("/incidents").status_code == 401


def test_bad_login(client):
    r = client.post("/auth/login", json={"username": "admin", "password": "nope"})
    assert r.status_code == 401


def test_correlation_and_escalation(client):
    result = _ingest(client, _samples()).json()
    assert result["received"] == 22
    # 12 alertes 5760 de la même IP -> un seul incident
    assert result["incidents_created"] < result["received"]

    headers = _login(client)
    incidents = client.get("/incidents", headers=headers).json()
    brute = [i for i in incidents if i["rule_id"] == "5760"]
    assert len(brute) == 1 and brute[0]["alert_count"] == 12
    assert brute[0]["mitre_technique_ids"] == ["T1110.001"]
    # force brute externe sur actif critique -> escaladée (seuil 60)
    assert brute[0]["status"] == "escalated"
    assert brute[0]["id"] in result["escalated"]


def test_lifecycle_and_rbac(client):
    _ingest(client, _samples())
    admin = _login(client)
    r = client.post("/users", headers=admin,
                    json={"username": "analyste1", "password": "Analyste-N1-pass", "role": "analyst_n1"})
    assert r.status_code == 201
    n1 = _login(client, "analyste1", "Analyste-N1-pass")

    new_incident = next(i for i in client.get("/incidents?status=new", headers=n1).json())
    iid = new_incident["id"]

    # N1 peut qualifier...
    r = client.post(f"/incidents/{iid}/transition", headers=n1,
                    json={"target": "triaged", "comment": "Vérifié"})
    assert r.status_code == 200 and r.json()["status"] == "triaged"
    # ...mais pas prendre en charge (réservé N2)
    r = client.post(f"/incidents/{iid}/transition", headers=n1, json={"target": "in_progress"})
    assert r.status_code == 403
    # N1 ne peut pas créer d'utilisateur
    r = client.post("/users", headers=n1,
                    json={"username": "x1", "password": "Whatever-pass-1", "role": "admin"})
    assert r.status_code == 403
    # transition interdite
    r = client.post(f"/incidents/{iid}/transition", headers=admin, json={"target": "closed"})
    assert r.status_code == 409

    for target in ("in_progress", "resolved", "closed"):
        r = client.post(f"/incidents/{iid}/transition", headers=admin, json={"target": target})
        assert r.status_code == 200, r.text

    detail = client.get(f"/incidents/{iid}", headers=admin).json()
    assert [e["to_status"] for e in detail["events"] if e["action"] == "transition"] == \
        ["triaged", "in_progress", "resolved", "closed"]

    kpis = client.get("/kpis", headers=n1).json()
    assert kpis["incidents_by_status"]["closed"] == 1
    assert kpis["mttr_minutes"] is not None

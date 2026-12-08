"""Tests unitaires des modules métier (sans base de données ni réseau)."""
import pytest

from app import lifecycle
from app.correlation import Correlator, correlation_key
from app.mitre import extract_mitre
from app.scoring import (RiskScorer, baseline_score, build_features, is_external_ip,
                         severity_from_score, tactic_weight)
from app.security import (create_token, decode_token, has_permission, hash_password,
                          verify_password)

SECRET = "x" * 40


# ---------- Sécurité ----------

def test_password_hash_roundtrip():
    stored = hash_password("S3cure-Passw0rd!")
    assert stored.startswith("pbkdf2_sha256$")
    assert verify_password("S3cure-Passw0rd!", stored)
    assert not verify_password("wrong", stored)


def test_password_hash_is_salted():
    assert hash_password("same") != hash_password("same")


def test_verify_rejects_malformed_hash():
    assert not verify_password("x", "not-a-hash")


def test_jwt_roundtrip_and_tampering():
    token = create_token("alice", "analyst_n1", SECRET, 5)
    assert decode_token(token, SECRET)["role"] == "analyst_n1"
    with pytest.raises(Exception):
        decode_token(token, "y" * 40)


def test_expired_jwt_is_rejected():
    token = create_token("alice", "analyst_n1", SECRET, -1)
    with pytest.raises(Exception):
        decode_token(token, SECRET)


def test_rbac_matrix():
    assert has_permission("analyst_n1", "incident:qualify")
    assert not has_permission("analyst_n1", "incident:close")
    assert has_permission("analyst_n2", "incident:close")
    assert not has_permission("analyst_n2", "user:manage")
    assert has_permission("admin", "user:manage")
    assert not has_permission("unknown_role", "incident:read")


# ---------- Cycle de vie ----------

def test_valid_transition_returns_permission():
    assert lifecycle.required_permission("new", "triaged") == "incident:qualify"
    assert lifecycle.required_permission("resolved", "closed") == "incident:close"


def test_forbidden_transition():
    with pytest.raises(lifecycle.TransitionError):
        lifecycle.required_permission("new", "closed")
    with pytest.raises(lifecycle.TransitionError):
        lifecycle.required_permission("closed", "in_progress")


def test_unknown_status():
    with pytest.raises(lifecycle.TransitionError):
        lifecycle.required_permission("new", "hacked")


# ---------- MITRE ----------

def test_mitre_from_rule():
    alert = {"rule": {"mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"],
                                "technique": ["Password Guessing"]}}}
    m = extract_mitre(alert)
    assert m["technique_ids"] == ["T1110.001"] and m["source"] == "wazuh_rule"


def test_mitre_group_fallback():
    m = extract_mitre({"rule": {"groups": ["web", "sql_injection"]}})
    assert m["technique_ids"] == ["T1190"] and m["source"] == "group_fallback"


def test_mitre_none():
    assert extract_mitre({"rule": {"groups": ["misc"]}})["source"] == "none"


# ---------- Scoring ----------

def test_external_ip_detection():
    assert is_external_ip("185.220.101.47")
    assert not is_external_ip("10.10.10.5")
    assert not is_external_ip("not-an-ip")
    assert not is_external_ip(None)


def test_tactic_weight_takes_most_severe():
    assert tactic_weight(["Discovery", "Impact"]) == 1.0
    assert tactic_weight([]) == 0.5


def test_score_increases_with_risk_factors():
    base = dict(rule_level=5, tactics=["Credential Access"], alert_count=1, cti_hit=False,
                asset_criticality=1, src_ip="10.0.0.1")
    low = baseline_score(build_features(**base))
    high = baseline_score(build_features(**{**base, "alert_count": 12, "cti_hit": True,
                                            "asset_criticality": 3, "src_ip": "185.220.101.47"}))
    assert 0 <= low < high <= 100


def test_features_are_clamped():
    f = build_features(rule_level=99, tactics=[], alert_count=0, cti_hit=False,
                       asset_criticality=9, src_ip=None)
    assert f["rule_level"] == 15 and f["alert_count"] == 1 and f["asset_criticality"] == 3


def test_severity_thresholds():
    assert severity_from_score(85) == "critical"
    assert severity_from_score(65) == "high"
    assert severity_from_score(45) == "medium"
    assert severity_from_score(10) == "low"


def test_scorer_without_model_uses_baseline(tmp_path):
    scorer = RiskScorer(str(tmp_path / "absent.joblib"))
    f = build_features(rule_level=10, tactics=["Impact"], alert_count=3, cti_hit=True,
                       asset_criticality=3, src_ip="8.8.8.8")
    score, method = scorer.score(f)
    assert method == "baseline" and score == baseline_score(f)


def test_scorer_with_trained_model(tmp_path):
    joblib = pytest.importorskip("joblib")
    from sklearn.ensemble import RandomForestClassifier

    X = [[2, 0.3, 1, 0, 1, 0], [3, 0.4, 1, 0, 1, 0], [12, 1.0, 10, 1, 3, 1], [10, 0.8, 8, 1, 3, 1]]
    model = RandomForestClassifier(n_estimators=10, random_state=0).fit(X, [0, 0, 1, 1])
    path = tmp_path / "m.joblib"
    joblib.dump(model, path)
    f = build_features(rule_level=12, tactics=["Impact"], alert_count=10, cti_hit=True,
                       asset_criticality=3, src_ip="8.8.8.8")
    score, method = RiskScorer(str(path)).score(f)
    assert method == "ml_model" and score > 50


# ---------- Corrélation ----------

def test_correlation_key_prefers_source_ip():
    assert correlation_key("5760", "1.2.3.4", "web") == "corr:5760:1.2.3.4"
    assert correlation_key("550", None, "files") == "corr:550:files"


def test_memory_correlator_maps_key_to_incident():
    c = Correlator(None, window_seconds=60)
    assert c.get_incident("k") is None
    c.set_incident("k", 42)
    assert c.get_incident("k") == 42


def test_memory_correlator_expires():
    c = Correlator(None, window_seconds=0)
    c.set_incident("k", 1)
    assert c.get_incident("k") is None

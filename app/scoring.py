"""Score de risque d'un incident (0-100).

- Si un modèle entraîné existe (MODEL_PATH), le score = probabilité "vrai positif" x 100.
- Sinon, un score de référence explicable (pondérations documentées ci-dessous).
Le modèle se ré-entraîne avec les décisions des analystes (scripts/train_model.py).
"""
import ipaddress
import logging
import os

log = logging.getLogger(__name__)

FEATURES = [
    "rule_level",        # niveau Wazuh 0-15
    "tactic_weight",     # gravité de la tactique ATT&CK la plus grave
    "alert_count",       # nombre d'alertes corrélées dans la fenêtre
    "cti_hit",           # IP source connue dans MISP (0/1)
    "asset_criticality", # 1 = standard, 2 = sensible, 3 = critique
    "external_source",   # IP source publique (0/1)
]

TACTIC_WEIGHTS = {
    "impact": 1.0,
    "exfiltration": 1.0,
    "command and control": 0.9,
    "lateral movement": 0.9,
    "privilege escalation": 0.85,
    "credential access": 0.8,
    "initial access": 0.75,
    "execution": 0.7,
    "persistence": 0.7,
    "defense evasion": 0.7,
    "collection": 0.7,
    "discovery": 0.4,
    "reconnaissance": 0.3,
}
DEFAULT_TACTIC_WEIGHT = 0.5


def tactic_weight(tactics: list[str]) -> float:
    if not tactics:
        return DEFAULT_TACTIC_WEIGHT
    return max(TACTIC_WEIGHTS.get(t.strip().lower(), DEFAULT_TACTIC_WEIGHT) for t in tactics)


def is_external_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global


def build_features(*, rule_level: int, tactics: list[str], alert_count: int,
                   cti_hit: bool, asset_criticality: int, src_ip: str | None) -> dict:
    return {
        "rule_level": max(0, min(int(rule_level), 15)),
        "tactic_weight": tactic_weight(tactics),
        "alert_count": max(1, int(alert_count)),
        "cti_hit": int(bool(cti_hit)),
        "asset_criticality": max(1, min(int(asset_criticality), 3)),
        "external_source": int(is_external_ip(src_ip)),
    }


def baseline_score(f: dict) -> float:
    """Pondérations (total 100) : gravité de la règle 30, tactique ATT&CK 20,
    volume corrélé 15 (plafonné à 10 alertes), IP connue en CTI 15,
    criticité de l'actif 15, source externe 5."""
    score = (
        f["rule_level"] / 15 * 30
        + f["tactic_weight"] * 20
        + min(f["alert_count"], 10) / 10 * 15
        + f["cti_hit"] * 15
        + f["asset_criticality"] / 3 * 15
        + f["external_source"] * 5
    )
    return round(min(score, 100.0), 1)


def severity_from_score(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


class RiskScorer:
    def __init__(self, model_path: str | None = None) -> None:
        self.model = None
        if model_path and os.path.exists(model_path):
            try:
                import joblib
                self.model = joblib.load(model_path)
                log.info("Modèle de scoring chargé : %s", model_path)
            except Exception:  # modèle corrompu ou incompatible : on garde le score de référence
                log.exception("Impossible de charger le modèle, score de référence utilisé")

    def score(self, features: dict) -> tuple[float, str]:
        if self.model is not None:
            vector = [[features[name] for name in FEATURES]]
            proba = float(self.model.predict_proba(vector)[0][1])
            return round(proba * 100, 1), "ml_model"
        return baseline_score(features), "baseline"

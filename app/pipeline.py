"""Traitement d'une alerte Wazuh : MITRE -> corrélation -> CTI -> score -> incident -> escalade."""
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from . import lifecycle
from .config import Settings
from .correlation import Correlator, correlation_key
from .integrations import misp_ip_lookup
from .mitre import extract_mitre
from .models import Alert, Incident, IncidentEvent, utcnow
from .scoring import RiskScorer, build_features, is_external_ip, severity_from_score

CTI_CACHE_TTL = 3600


def parse_wazuh_timestamp(value: str | None) -> datetime:
    if not value:
        return utcnow()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return utcnow()


def _aware(value: datetime) -> datetime:
    """SQLite renvoie des dates sans fuseau : on les considère en UTC."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _src_ip(alert: dict) -> str | None:
    data = alert.get("data", {}) or {}
    return data.get("srcip") or (data.get("win", {}) or {}).get("eventdata", {}).get("ipAddress")


def _cti_hit(ip: str | None, correlator: Correlator, settings: Settings) -> bool:
    if not ip or not is_external_ip(ip) or not settings.misp_url:
        return False
    cache_key = f"cti:{ip}"
    cached = correlator.cache_get(cache_key)
    if cached is not None:  # Redis est créé avec decode_responses=True
        return cached == "1"
    hit = misp_ip_lookup(ip, settings.misp_url, settings.misp_key, settings.misp_verify_tls)
    correlator.cache_set(cache_key, "1" if hit else "0", CTI_CACHE_TTL)
    return hit


def _rescore(incident: Incident, scorer: RiskScorer, settings: Settings) -> None:
    features = build_features(
        rule_level=incident.score_features.get("rule_level", 0),
        tactics=incident.mitre_tactics,
        alert_count=incident.alert_count,
        cti_hit=incident.cti_hit,
        asset_criticality=settings.asset_criticality.get(incident.agent_name or "", 1),
        src_ip=incident.src_ip,
    )
    score, method = scorer.score(features)
    incident.score_features = features
    incident.risk_score = score
    incident.scoring_method = method
    incident.severity = severity_from_score(score)


def _maybe_escalate(session: Session, incident: Incident, settings: Settings) -> bool:
    if incident.risk_score < settings.escalation_threshold:
        return False
    if incident.status not in (lifecycle.NEW, lifecycle.TRIAGED, lifecycle.IN_PROGRESS):
        return False
    previous = incident.status
    incident.status = lifecycle.ESCALATED
    session.add(IncidentEvent(
        incident=incident, actor="system", action="auto_escalation",
        from_status=previous, to_status=lifecycle.ESCALATED,
        comment=f"Score {incident.risk_score} >= seuil {settings.escalation_threshold}",
    ))
    return True


def process_alert(session: Session, alert: dict, correlator: Correlator,
                  scorer: RiskScorer, settings: Settings) -> tuple[Incident, bool, bool]:
    """Renvoie (incident, créé ?, escaladé à l'instant ?)."""
    rule = alert.get("rule", {}) or {}
    rule_id = str(rule.get("id", "unknown"))
    level = int(rule.get("level", 0) or 0)
    agent_name = (alert.get("agent", {}) or {}).get("name")
    src_ip = _src_ip(alert)
    ts = parse_wazuh_timestamp(alert.get("timestamp"))
    mitre = extract_mitre(alert)
    key = correlation_key(rule_id, src_ip, agent_name)

    incident = None
    existing_id = correlator.get_incident(key)
    if existing_id is not None:
        candidate = session.get(Incident, existing_id)
        if candidate is not None and candidate.status in lifecycle.OPEN_STATUSES:
            incident = candidate

    created = incident is None
    if created:
        incident = Incident(
            title=f"{rule.get('description', 'Alerte Wazuh')} ({src_ip or agent_name or 'source inconnue'})"[:255],
            status=lifecycle.NEW,
            severity="low",
            risk_score=0.0,
            scoring_method="baseline",
            score_features={"rule_level": level},
            mitre_technique_ids=mitre["technique_ids"],
            mitre_tactics=mitre["tactics"],
            rule_id=rule_id,
            rule_description=rule.get("description", ""),
            agent_name=agent_name,
            src_ip=src_ip,
            cti_hit=_cti_hit(src_ip, correlator, settings),
            alert_count=1,
            correlation_key=key,
            first_seen=ts,
            last_seen=ts,
        )
        session.add(incident)
        session.add(IncidentEvent(incident=incident, actor="system", action="created",
                                  to_status=lifecycle.NEW, comment=f"Règle Wazuh {rule_id}"))
    else:
        incident.alert_count += 1
        incident.last_seen = max(_aware(incident.last_seen), ts)
        incident.score_features = {**incident.score_features,
                                   "rule_level": max(level, incident.score_features.get("rule_level", 0))}

    session.add(Alert(incident=incident, wazuh_id=alert.get("id"), rule_id=rule_id,
                      level=level, timestamp=ts, raw=alert))
    _rescore(incident, scorer, settings)
    escalated = _maybe_escalate(session, incident, settings)
    session.flush()  # attribue un id à l'incident
    correlator.set_incident(key, incident.id)
    return incident, created, escalated

"""SOC-Triage AI — API de triage d'incidents augmentée par IA."""
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated

import jwt
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import db, lifecycle
from .config import settings
from .correlation import Correlator
from .integrations import notify_shuffle
from .models import Incident, IncidentEvent, User, utcnow
from .pipeline import process_alert
from .schemas import (CommentRequest, IncidentDetail, IncidentOut, IngestResult, LoginRequest,
                      TokenResponse, TransitionRequest, UserCreate, UserOut)
from .scoring import RiskScorer
from .security import (constant_time_equals, create_token, decode_token, has_permission,
                       hash_password, verify_password)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("soc-triage")

MAX_ALERTS_PER_REQUEST = 500
# Empreinte factice : on vérifie quand même un mot de passe si l'utilisateur n'existe pas,
# pour que le temps de réponse ne révèle pas quels comptes existent.
_DUMMY_HASH = hash_password("dummy-password-for-timing")

state: dict = {}


def _build_correlator() -> Correlator:
    client = None
    if settings.redis_url:
        import redis
        client = redis.Redis.from_url(settings.redis_url, decode_responses=True)
    return Correlator(client, settings.correlation_window)


def _seed_admin(session: Session) -> None:
    if session.scalar(select(func.count()).select_from(User)):
        return
    if len(settings.admin_password) < 12:
        raise RuntimeError("ADMIN_PASSWORD (12 caractères min.) est requis au premier démarrage")
    session.add(User(username=settings.admin_username,
                     password_hash=hash_password(settings.admin_password), role="admin"))
    session.commit()
    log.info("Compte administrateur initial créé : %s", settings.admin_username)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.validate()
    engine = db.init_engine(settings.database_url)
    db.Base.metadata.create_all(engine)
    with db.SessionLocal() as session:
        _seed_admin(session)
    state["correlator"] = _build_correlator()
    state["scorer"] = RiskScorer(settings.model_path)
    yield


app = FastAPI(title="SOC-Triage AI", version="0.1.0", lifespan=lifespan,
              docs_url="/docs", redoc_url=None)
bearer = HTTPBearer(auto_error=False)
SessionDep = Annotated[Session, Depends(db.get_session)]


# ---------- Authentification / autorisation ----------

def current_user(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
                 session: SessionDep) -> User:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentification requise",
                                 headers={"WWW-Authenticate": "Bearer"})
    if credentials is None:
        raise unauthorized
    try:
        claims = decode_token(credentials.credentials, settings.jwt_secret)
    except jwt.PyJWTError:
        raise unauthorized from None
    user = session.scalar(select(User).where(User.username == claims["sub"]))
    if user is None:
        raise unauthorized
    return user


def require(permission: str):
    def checker(user: Annotated[User, Depends(current_user)]) -> User:
        if not has_permission(user.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Droits insuffisants")
        return user
    return checker


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/auth/login", response_model=TokenResponse)
def login(body: LoginRequest, session: SessionDep) -> TokenResponse:
    user = session.scalar(select(User).where(User.username == body.username))
    valid = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)
    if user is None or not valid:
        log.warning("Échec de connexion pour %r", body.username)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Identifiants invalides")
    token = create_token(user.username, user.role, settings.jwt_secret, settings.jwt_ttl_minutes)
    return TokenResponse(access_token=token, role=user.role)


@app.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, session: SessionDep,
                admin: Annotated[User, Depends(require("user:manage"))]) -> User:
    if session.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Utilisateur déjà existant")
    user = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    session.add(user)
    session.commit()
    log.info("%s a créé l'utilisateur %s (%s)", admin.username, user.username, user.role)
    return user


# ---------- Ingestion des alertes Wazuh ----------

@app.post("/ingest/wazuh", response_model=IngestResult)
def ingest_wazuh(payload: dict | list[dict], background: BackgroundTasks, session: SessionDep,
                 x_ingest_token: Annotated[str | None, Header()] = None) -> IngestResult:
    if not x_ingest_token or not constant_time_equals(x_ingest_token, settings.ingest_token):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Jeton d'ingestion invalide")
    alerts = payload if isinstance(payload, list) else [payload]
    if len(alerts) > MAX_ALERTS_PER_REQUEST:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Trop d'alertes par requête")

    created = updated = 0
    escalated: list[Incident] = []
    for alert in alerts:
        incident, is_new, is_escalated = process_alert(
            session, alert, state["correlator"], state["scorer"], settings)
        created += int(is_new)
        updated += int(not is_new)
        if is_escalated:
            escalated.append(incident)
    session.commit()

    for incident in escalated:
        background.add_task(notify_shuffle, settings.shuffle_webhook_url, {
            "incident_id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "risk_score": incident.risk_score,
            "mitre": incident.mitre_technique_ids,
            "src_ip": incident.src_ip,
            "agent": incident.agent_name,
        })
    return IngestResult(received=len(alerts), incidents_created=created,
                        incidents_updated=updated, escalated=[i.id for i in escalated])


# ---------- Incidents ----------

@app.get("/incidents", response_model=list[IncidentOut])
def list_incidents(session: SessionDep, _: Annotated[User, Depends(require("incident:read"))],
                   status_filter: Annotated[str | None, Query(alias="status")] = None,
                   severity: str | None = None,
                   limit: Annotated[int, Query(ge=1, le=200)] = 50) -> list[Incident]:
    query = select(Incident).order_by(Incident.risk_score.desc(), Incident.id.desc()).limit(limit)
    if status_filter:
        query = query.where(Incident.status == status_filter)
    if severity:
        query = query.where(Incident.severity == severity)
    return list(session.scalars(query))


def _get_incident(session: Session, incident_id: int) -> Incident:
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident introuvable")
    return incident


def _detail(incident: Incident) -> IncidentDetail:
    detail = IncidentDetail.model_validate(incident)
    detail.allowed_transitions = lifecycle.allowed_targets(incident.status)
    return detail


@app.get("/incidents/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: int, session: SessionDep,
                 _: Annotated[User, Depends(require("incident:read"))]) -> IncidentDetail:
    return _detail(_get_incident(session, incident_id))


@app.post("/incidents/{incident_id}/transition", response_model=IncidentDetail)
def transition(incident_id: int, body: TransitionRequest, background: BackgroundTasks,
               session: SessionDep, user: Annotated[User, Depends(current_user)]) -> IncidentDetail:
    incident = _get_incident(session, incident_id)
    try:
        permission = lifecycle.required_permission(incident.status, body.target)
    except lifecycle.TransitionError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    if not has_permission(user.role, permission):
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"Permission requise : {permission}")

    previous = incident.status
    incident.status = body.target
    now = utcnow()
    if previous == lifecycle.NEW and incident.acknowledged_at is None:
        incident.acknowledged_at = now
    if body.target in (lifecycle.RESOLVED, lifecycle.FALSE_POSITIVE):
        incident.resolved_at = now
    if body.target == lifecycle.IN_PROGRESS:
        incident.assigned_to = user.username
        if previous == lifecycle.RESOLVED:
            incident.resolved_at = None
    session.add(IncidentEvent(incident=incident, actor=user.username, action="transition",
                              from_status=previous, to_status=body.target, comment=body.comment))
    session.commit()

    if body.target == lifecycle.ESCALATED:
        background.add_task(notify_shuffle, settings.shuffle_webhook_url, {
            "incident_id": incident.id, "title": incident.title, "severity": incident.severity,
            "risk_score": incident.risk_score, "escalated_by": user.username,
        })
    return _detail(incident)


@app.post("/incidents/{incident_id}/comments", response_model=IncidentDetail)
def comment(incident_id: int, body: CommentRequest, session: SessionDep,
            user: Annotated[User, Depends(require("incident:comment"))]) -> IncidentDetail:
    incident = _get_incident(session, incident_id)
    session.add(IncidentEvent(incident=incident, actor=user.username, action="comment",
                              comment=body.comment))
    session.commit()
    return _detail(incident)


# ---------- Indicateurs ----------

def _avg_minutes(values: list[tuple[datetime, datetime]]) -> float | None:
    durations = []
    for start, end in values:
        if start and end:
            start = start if start.tzinfo else start.replace(tzinfo=timezone.utc)
            end = end if end.tzinfo else end.replace(tzinfo=timezone.utc)
            durations.append((end - start).total_seconds() / 60)
    return round(sum(durations) / len(durations), 1) if durations else None


@app.get("/kpis")
def kpis(session: SessionDep, _: Annotated[User, Depends(require("kpi:read"))]) -> dict:
    by_status = dict(session.execute(
        select(Incident.status, func.count()).group_by(Incident.status)).all())
    by_severity = dict(session.execute(
        select(Incident.severity, func.count())
        .where(Incident.status.in_(lifecycle.OPEN_STATUSES))
        .group_by(Incident.severity)).all())
    ack = session.execute(select(Incident.created_at, Incident.acknowledged_at)).all()
    res = session.execute(select(Incident.created_at, Incident.resolved_at)
                          .where(Incident.status != lifecycle.FALSE_POSITIVE)).all()
    closed_total = sum(by_status.get(s, 0) for s in
                       (lifecycle.RESOLVED, lifecycle.CLOSED, lifecycle.FALSE_POSITIVE))
    fp_rate = round(by_status.get(lifecycle.FALSE_POSITIVE, 0) / closed_total * 100, 1) \
        if closed_total else None
    return {
        "incidents_by_status": by_status,
        "open_incidents_by_severity": by_severity,
        "mtta_minutes": _avg_minutes(ack),   # délai moyen de prise en charge
        "mttr_minutes": _avg_minutes(res),   # délai moyen de résolution
        "false_positive_rate_percent": fp_rate,
    }

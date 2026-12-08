"""Cycle de vie d'un incident, inspiré des phases d'ISO/IEC 27035
(détection et signalement -> évaluation et décision -> réponse -> retour d'expérience)."""

NEW = "new"                    # signalé (créé à partir d'une alerte)
TRIAGED = "triaged"            # qualifié par un analyste N1
IN_PROGRESS = "in_progress"    # en traitement
ESCALATED = "escalated"        # escaladé (N2 / SOAR)
RESOLVED = "resolved"          # résolu
CLOSED = "closed"              # clôturé après retour d'expérience
FALSE_POSITIVE = "false_positive"

STATUSES = (NEW, TRIAGED, IN_PROGRESS, ESCALATED, RESOLVED, CLOSED, FALSE_POSITIVE)
OPEN_STATUSES = (NEW, TRIAGED, IN_PROGRESS, ESCALATED)

# (état actuel, état cible) -> permission requise
TRANSITIONS = {
    (NEW, TRIAGED): "incident:qualify",
    (NEW, FALSE_POSITIVE): "incident:qualify",
    (NEW, ESCALATED): "incident:escalate",
    (TRIAGED, IN_PROGRESS): "incident:handle",
    (TRIAGED, ESCALATED): "incident:escalate",
    (TRIAGED, FALSE_POSITIVE): "incident:qualify",
    (IN_PROGRESS, ESCALATED): "incident:escalate",
    (IN_PROGRESS, RESOLVED): "incident:handle",
    (ESCALATED, IN_PROGRESS): "incident:handle",
    (ESCALATED, RESOLVED): "incident:handle",
    (RESOLVED, IN_PROGRESS): "incident:handle",  # réouverture
    (RESOLVED, CLOSED): "incident:close",
}


class TransitionError(ValueError):
    """Transition impossible depuis l'état actuel."""


def required_permission(current: str, target: str) -> str:
    if target not in STATUSES:
        raise TransitionError(f"État inconnu : {target}")
    try:
        return TRANSITIONS[(current, target)]
    except KeyError:
        raise TransitionError(f"Transition interdite : {current} -> {target}") from None


def allowed_targets(current: str) -> list[str]:
    return [t for (c, t) in TRANSITIONS if c == current]

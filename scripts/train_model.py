"""Entraîne le modèle de scoring à partir des décisions des analystes.

Étiquettes : incident clôturé comme faux positif = 0 ; résolu ou clôturé = 1.
Le score de référence sert tant qu'il n'y a pas assez de décisions.

Usage (dans le conteneur) : docker compose exec api python scripts/train_model.py
"""
import os
import sys

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import lifecycle  # noqa: E402
from app.models import Incident  # noqa: E402
from app.scoring import FEATURES  # noqa: E402

MIN_SAMPLES = 30


def main() -> None:
    engine = create_engine(os.environ["DATABASE_URL"])
    labels = {lifecycle.FALSE_POSITIVE: 0, lifecycle.RESOLVED: 1, lifecycle.CLOSED: 1}
    with Session(engine) as session:
        rows = session.scalars(select(Incident).where(Incident.status.in_(labels))).all()
        X = [[r.score_features.get(f, 0) for f in FEATURES] for r in rows]
        y = [labels[r.status] for r in rows]

    if len(y) < MIN_SAMPLES or len(set(y)) < 2:
        sys.exit(f"Pas assez de décisions d'analystes ({len(y)}, il en faut {MIN_SAMPLES} "
                 "avec des vrais et des faux positifs). Le score de référence reste actif.")

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, stratify=y,
                                                        random_state=42)
    model = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42)
    model.fit(X_train, y_train)
    print(classification_report(y_test, model.predict(X_test), digits=3))

    path = os.environ.get("MODEL_PATH", "models/risk_model.joblib")
    joblib.dump(model, path)
    print(f"Modèle enregistré : {path} (redémarre l'API pour le charger)")


if __name__ == "__main__":
    main()

"""Configuration lue depuis les variables d'environnement (voir .env.example)."""
import json
import os


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


class Settings:
    def __init__(self) -> None:
        self.database_url = os.getenv(
            "DATABASE_URL", "postgresql+psycopg2://soc:soc@postgres:5432/soctriage"
        )
        # Vide = corrélation en mémoire (pratique pour les tests, pas pour la prod)
        self.redis_url = os.getenv("REDIS_URL", "")
        self.jwt_secret = os.getenv("JWT_SECRET", "")
        self.jwt_ttl_minutes = int(os.getenv("JWT_TTL_MINUTES", "60"))
        self.ingest_token = os.getenv("INGEST_TOKEN", "")
        self.admin_username = os.getenv("ADMIN_USERNAME", "admin")
        self.admin_password = os.getenv("ADMIN_PASSWORD", "")
        self.shuffle_webhook_url = os.getenv("SHUFFLE_WEBHOOK_URL", "")
        self.escalation_threshold = float(os.getenv("ESCALATION_THRESHOLD", "60"))
        self.correlation_window = int(os.getenv("CORRELATION_WINDOW_SECONDS", "300"))
        self.model_path = os.getenv("MODEL_PATH", "models/risk_model.joblib")
        self.misp_url = os.getenv("MISP_URL", "")
        self.misp_key = os.getenv("MISP_KEY", "")
        self.misp_verify_tls = _bool("MISP_VERIFY_TLS", True)
        # Criticité des actifs : {"srv-dossiers-patients": 3, "dc01": 3, "poste-accueil": 1}
        try:
            self.asset_criticality = json.loads(os.getenv("ASSET_CRITICALITY", "{}"))
        except json.JSONDecodeError:
            self.asset_criticality = {}

    def validate(self) -> None:
        """Refuse de démarrer avec des secrets absents ou faibles."""
        problems = []
        if len(self.jwt_secret) < 32:
            problems.append("JWT_SECRET doit faire au moins 32 caractères")
        if len(self.ingest_token) < 24:
            problems.append("INGEST_TOKEN doit faire au moins 24 caractères")
        if problems:
            raise RuntimeError("Configuration invalide : " + " ; ".join(problems))


settings = Settings()

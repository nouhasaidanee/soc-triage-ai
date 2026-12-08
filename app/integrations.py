"""Intégrations sortantes : enrichissement CTI (MISP) et escalade SOAR (Shuffle)."""
import json
import logging
import ssl
import urllib.error
import urllib.request

log = logging.getLogger(__name__)


def _post_json(url: str, payload: dict, headers: dict | None = None,
               timeout: float = 5.0, verify_tls: bool = True) -> dict | None:
    if not url.lower().startswith(("https://", "http://")):
        raise ValueError("Seules les URL http(s) sont autorisées")
    data = json.dumps(payload, default=str).encode()
    request = urllib.request.Request(url, data=data, method="POST")
    request.add_header("Content-Type", "application/json")
    request.add_header("Accept", "application/json")
    for name, value in (headers or {}).items():
        request.add_header(name, value)
    context = ssl.create_default_context()
    if not verify_tls:  # lab avec certificat auto-signé uniquement (MISP_VERIFY_TLS=false)
        context.check_hostname = False  # nosemgrep
        context.verify_mode = ssl.CERT_NONE  # nosemgrep
    with urllib.request.urlopen(request, timeout=timeout, context=context) as response:  # nosemgrep  # URL fixée par la configuration
        body = response.read()
        return json.loads(body) if body else None


def misp_ip_lookup(ip: str, misp_url: str, misp_key: str, verify_tls: bool = True) -> bool:
    """True si l'IP figure comme attribut IDS dans MISP."""
    if not (ip and misp_url and misp_key):
        return False
    try:
        result = _post_json(
            misp_url.rstrip("/") + "/attributes/restSearch",
            {"value": ip, "type": ["ip-src", "ip-dst"], "to_ids": 1, "limit": 1},
            headers={"Authorization": misp_key},
            verify_tls=verify_tls,
        )
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
        log.warning("Recherche MISP impossible pour %s", ip)
        return False
    attributes = ((result or {}).get("response") or {}).get("Attribute") or []
    return len(attributes) > 0


def notify_shuffle(webhook_url: str, payload: dict) -> bool:
    if not webhook_url:
        return False
    try:
        _post_json(webhook_url, payload)
        return True
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
        log.exception("Échec de l'escalade vers Shuffle")
        return False

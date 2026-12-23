"""
permits.py -- Permisos firmados por agente (Dia 1 de la fase 1).

Un permiso dice, firmado por un emisor de confianza:
  - a QUE agente se le da,
  - QUE acciones puede hacer,
  - con QUE alcance (dominios, herramientas...),
  - con QUE topes acumulados (dinero, acciones, datos) -> ver ledger.py,
  - y HASTA CUANDO.

Lo que no esta en el permiso no se puede hacer. Un permiso alterado,
vencido, revocado, de otro agente o firmado por una clave desconocida se
rechaza. Toda duda -> rechazo (fail-closed).

Formato (JSON):
  {"payload": {...campos...}, "sig": "<base64url Ed25519>"}
La firma cubre el JSON canonico del payload con un prefijo de dominio.
"""
from __future__ import annotations

import math
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from aval_crypto import (
    DOMAIN_PERMIT,
    CryptoError,
    Signer,
    canonical_json,
    strict_loads,
    verify,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PERMIT_VERSION = 1
CLOCK_SKEW_S = 30
DEFAULT_MAX_VALIDITY_S = 24 * 3600

KNOWN_CAPS = {"spend_usd", "actions", "data_bytes", "tokens"}
_NAME_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
_REQUIRED = {"v", "permit_id", "agent_id", "issuer", "issued_at", "not_before",
             "expires_at", "actions", "scope", "caps"}


class PermitError(Exception):
    """El permiso no es valido o no cubre la accion pedida."""


@dataclass(frozen=True)
class Permit:
    permit_id: str
    agent_id: str
    issuer: str
    issued_at: int
    not_before: int
    expires_at: int
    actions: tuple
    scope: dict
    caps: dict
    raw: str = field(repr=False, compare=False)


# --------------------------------------------------------------- registro
class KeyRegistry:
    """Claves publicas de los emisores en los que se confia, y listas de
    revocacion. Revocar una clave invalida TODOS sus permisos al instante."""

    def __init__(self, max_validity_s: int = DEFAULT_MAX_VALIDITY_S):
        self._keys: dict[str, Ed25519PublicKey] = {}
        self._revoked_keys: set[str] = set()
        self._revoked_permits: set[str] = set()
        self._frozen_agents: set[str] = set()
        self.max_validity_s = max_validity_s
        self._lock = threading.Lock()

    def trust(self, kid: str, public_key: Ed25519PublicKey) -> None:
        with self._lock:
            self._keys[kid] = public_key

    def revoke_key(self, kid: str) -> None:
        with self._lock:
            self._revoked_keys.add(kid)

    def revoke_permit(self, permit_id: str) -> None:
        with self._lock:
            self._revoked_permits.add(permit_id)

    def freeze_agent(self, agent_id: str) -> None:
        with self._lock:
            self._frozen_agents.add(agent_id)

    def unfreeze_agent(self, agent_id: str) -> None:
        with self._lock:
            self._frozen_agents.discard(agent_id)

    def is_frozen(self, agent_id: str) -> bool:
        return agent_id in self._frozen_agents

    def key_for(self, kid: str) -> Ed25519PublicKey:
        with self._lock:
            if kid in self._revoked_keys:
                raise PermitError("La clave del emisor fue revocada")
            pk = self._keys.get(kid)
        if pk is None:
            raise PermitError("Emisor desconocido")
        return pk

    def is_permit_revoked(self, permit_id: str) -> bool:
        return permit_id in self._revoked_permits


# ------------------------------------------------------------------ emitir
def issue_permit(
    signer: Signer,
    agent_id: str,
    actions: list,
    caps: dict,
    scope: dict | None = None,
    valid_for_s: int = 3600,
    now: float | None = None,
) -> str:
    """Crea y firma un permiso. Devuelve el texto JSON listo para entregar."""
    t = int(now if now is not None else time.time())
    payload = {
        "v": PERMIT_VERSION,
        "permit_id": str(uuid.uuid4()),
        "agent_id": agent_id,
        "issuer": signer.kid,
        "issued_at": t,
        "not_before": t,
        "expires_at": t + int(valid_for_s),
        "actions": sorted(set(actions)),
        "scope": scope or {},
        "caps": caps,
    }
    _validate_payload(payload, max_validity_s=None)  # no emitir basura
    sig = signer.sign(DOMAIN_PERMIT, canonical_json(payload))
    return canonical_json({"payload": payload, "sig": sig}).decode("utf-8")


# ------------------------------------------------------------- verificar
def verify_permit(
    token: str,
    registry: KeyRegistry,
    agent_id: str,
    action: str | None = None,
    now: float | None = None,
) -> Permit:
    """Verifica todo lo verificable sin mirar el consumo (eso es ledger.py).
    Lanza PermitError ante cualquier problema."""
    t = now if now is not None else time.time()
    try:
        doc = strict_loads(token)
    except CryptoError as exc:
        raise PermitError(f"Permiso ilegible: {exc}") from exc

    if not isinstance(doc, dict) or set(doc) != {"payload", "sig"}:
        raise PermitError("Estructura de permiso invalida")
    payload, sig = doc["payload"], doc["sig"]
    if not isinstance(payload, dict) or not isinstance(sig, str):
        raise PermitError("Estructura de permiso invalida")

    # 1) firma PRIMERO: nada de lo que dice el permiso se interpreta hasta
    #    saber que lo firmo un emisor de confianza.
    issuer = payload.get("issuer")
    if not isinstance(issuer, str) or not issuer:
        raise PermitError("Estructura de permiso invalida")
    pk = registry.key_for(issuer)
    try:
        verify(pk, DOMAIN_PERMIT, canonical_json(payload), sig)
    except CryptoError as exc:
        raise PermitError(f"Firma rechazada: {exc}") from exc

    # 2) forma del contenido (ya firmado)
    _validate_payload(payload, max_validity_s=registry.max_validity_s)

    # 3) estado y tiempo
    if registry.is_permit_revoked(payload["permit_id"]):
        raise PermitError("Permiso revocado")
    if payload["agent_id"] != agent_id:
        raise PermitError("El permiso pertenece a otro agente")
    if registry.is_frozen(agent_id):
        raise PermitError("Agente congelado")
    if t + CLOCK_SKEW_S < payload["not_before"]:
        raise PermitError("Permiso todavia no valido")
    if t >= payload["expires_at"]:
        raise PermitError("Permiso vencido")

    # 4) accion pedida
    if action is not None and action not in payload["actions"]:
        raise PermitError(f"La accion '{action}' no esta en el permiso")

    return Permit(
        permit_id=payload["permit_id"],
        agent_id=payload["agent_id"],
        issuer=payload["issuer"],
        issued_at=payload["issued_at"],
        not_before=payload["not_before"],
        expires_at=payload["expires_at"],
        actions=tuple(payload["actions"]),
        scope=payload["scope"],
        caps=payload["caps"],
        raw=token,
    )


def check_scope(permit: Permit, key: str, value: Any) -> None:
    """Comprueba que `value` este dentro de la lista `scope[key]`.
    Si el permiso no define ese alcance, se rechaza (lista cerrada)."""
    allowed = permit.scope.get(key)
    if allowed is None:
        raise PermitError(f"El permiso no define el alcance '{key}'")
    if value not in allowed:
        raise PermitError(f"'{value}' esta fuera del alcance '{key}'")


# --------------------------------------------------------------- forma
def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_number(v: Any) -> bool:
    return (_is_int(v) or isinstance(v, float)) and math.isfinite(v)


def _validate_payload(p: dict, max_validity_s: int | None) -> None:
    keys = set(p)
    if keys != _REQUIRED:
        missing, extra = _REQUIRED - keys, keys - _REQUIRED
        raise PermitError(f"Campos invalidos (faltan {sorted(missing)}, sobran {sorted(extra)})")
    if p["v"] != PERMIT_VERSION or not _is_int(p["v"]):
        raise PermitError("Version de permiso no soportada")
    for k in ("permit_id", "agent_id", "issuer"):
        if not isinstance(p[k], str) or not _NAME_RE.match(p[k]):
            raise PermitError(f"Campo '{k}' invalido")
    for k in ("issued_at", "not_before", "expires_at"):
        if not _is_int(p[k]) or p[k] < 0:
            raise PermitError(f"Campo '{k}' invalido")
    if not p["issued_at"] <= p["not_before"] < p["expires_at"]:
        raise PermitError("Fechas incoherentes")
    if max_validity_s is not None and p["expires_at"] - p["not_before"] > max_validity_s:
        raise PermitError("Permiso con vigencia demasiado larga")

    acts = p["actions"]
    if (not isinstance(acts, list) or not 1 <= len(acts) <= 256
            or not all(isinstance(a, str) and _NAME_RE.match(a) for a in acts)
            or len(set(acts)) != len(acts) or "*" in acts):
        raise PermitError("Lista de acciones invalida")

    scope = p["scope"]
    if not isinstance(scope, dict) or len(scope) > 32:
        raise PermitError("Alcance invalido")
    for k, v in scope.items():
        if not _NAME_RE.match(k) or not isinstance(v, list) or len(v) > 1024:
            raise PermitError(f"Alcance '{k}' invalido")
        if not all(isinstance(x, str) and 0 < len(x) <= 512 for x in v):
            raise PermitError(f"Alcance '{k}' invalido")

    caps = p["caps"]
    if not isinstance(caps, dict) or not caps:
        raise PermitError("Un permiso debe tener al menos un tope")
    for k, v in caps.items():
        if k not in KNOWN_CAPS:
            raise PermitError(f"Tope desconocido: {k}")
        if not _is_number(v) or v < 0:
            raise PermitError(f"Tope '{k}' invalido")

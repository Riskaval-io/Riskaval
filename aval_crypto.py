"""
aval_crypto.py -- Base criptografica comun de RiskAval.

- Firmas Ed25519 (libreria `cryptography`).
- JSON canonico: el mismo objeto produce siempre los mismos bytes, asi la
  firma no depende del orden de las claves ni de espacios.
- Lectura estricta de JSON: rechaza claves duplicadas, NaN/Infinity y
  documentos demasiado grandes (trucos clasicos para que el verificador y
  el emisor "lean" cosas distintas).
- Separacion de dominio: cada tipo de firma lleva un prefijo distinto, para
  que una firma de un permiso nunca valga como firma de una entrada del
  registro, ni al reves.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MAX_DOC_BYTES = 64 * 1024

DOMAIN_PERMIT = b"riskaval/permit/v1\x00"
DOMAIN_AUDIT = b"riskaval/audit-entry/v1\x00"
DOMAIN_CHECKPOINT = b"riskaval/audit-checkpoint/v1\x00"


class CryptoError(Exception):
    """Firma, clave o documento invalido."""


# ----------------------------------------------------------------- JSON
def canonical_json(obj: Any) -> bytes:
    try:
        return json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise CryptoError(f"Objeto no serializable de forma canonica: {exc}") from exc


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise CryptoError(f"Clave duplicada en JSON: {k!r}")
        out[k] = v
    return out


def _no_constants(name):
    raise CryptoError(f"Valor no permitido en JSON: {name}")


def strict_loads(data: str | bytes) -> Any:
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > MAX_DOC_BYTES:
        raise CryptoError("Documento demasiado grande")
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constants,
        )
    except CryptoError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise CryptoError(f"JSON invalido: {exc}") from exc


# ------------------------------------------------------------- base64url
def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str) or len(text) > 4096:
        raise CryptoError("base64 invalido")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as exc:
        raise CryptoError("base64 invalido") from exc
    if b64e(raw) != text:  # una sola forma valida de escribir cada firma
        raise CryptoError("base64 no canonico")
    return raw


# ------------------------------------------------------------------ claves
def key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:32]


class Signer:
    """Guarda una clave privada y firma con separacion de dominio."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None):
        self._sk = private_key or Ed25519PrivateKey.generate()
        self.public_key = self._sk.public_key()
        self.kid = key_id(self.public_key)

    @classmethod
    def from_pem(cls, pem: bytes, password: bytes | None = None) -> "Signer":
        sk = serialization.load_pem_private_key(pem, password=password)
        if not isinstance(sk, Ed25519PrivateKey):
            raise CryptoError("Solo se aceptan claves Ed25519")
        return cls(sk)

    def to_pem(self, password: bytes | None = None) -> bytes:
        enc = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        return self._sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)

    def public_pem(self) -> bytes:
        return self.public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def sign(self, domain: bytes, message: bytes) -> str:
        return b64e(self._sk.sign(domain + message))


def load_public_pem(pem: bytes) -> Ed25519PublicKey:
    pk = serialization.load_pem_public_key(pem)
    if not isinstance(pk, Ed25519PublicKey):
        raise CryptoError("Solo se aceptan claves publicas Ed25519")
    return pk


def verify(public_key: Ed25519PublicKey, domain: bytes, message: bytes, signature: str) -> None:
    sig = b64d(signature)
    if len(sig) != 64:
        raise CryptoError("Firma con largo invalido")
    try:
        public_key.verify(sig, domain + message)
    except InvalidSignature as exc:
        raise CryptoError("Firma invalida") from exc


def sha256_hex(domain: bytes, message: bytes) -> str:
    return hashlib.sha256(domain + message).hexdigest()

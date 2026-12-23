"""
audit_chain.py -- Registro encadenado y firmado (Dia 2 de la fase 1).

Cada entrada guarda el hash de la anterior y va firmada por la clave de
Aval. Si alguien cambia, borra, reordena o inserta una linea, la cadena
deja de cuadrar y verify_chain() dice exactamente donde.

Borrar las ULTIMAS lineas no rompe la cadena por si solo. Para eso existen
los puntos de control firmados (checkpoint): se guardan aparte (otro
servidor, otro disco, o se envian por correo/telegram). Al verificar con
un punto de control, si el archivo es mas corto que lo que el punto de
control dice, se detecta el recorte.

Formato del archivo: una entrada JSON por linea (JSONL), con
  seq, ts, prev, data, hash, kid, sig.
"""
from __future__ import annotations

import fcntl
import os
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterable

from aval_crypto import (
    DOMAIN_AUDIT,
    DOMAIN_CHECKPOINT,
    MAX_DOC_BYTES,
    CryptoError,
    Signer,
    canonical_json,
    sha256_hex,
    strict_loads,
    verify,
)

GENESIS = "0" * 64
_ENTRY_KEYS = {"seq", "ts", "prev", "data", "hash", "kid", "sig"}


class ChainError(Exception):
    """La cadena esta rota, alterada o no se puede escribir con seguridad."""


@dataclass(frozen=True)
class Head:
    seq: int  # seq de la ultima entrada (-1 si vacio)
    hash: str


def _entry_hash(seq: int, ts: float, prev: str, data: Any) -> str:
    return sha256_hex(DOMAIN_AUDIT, canonical_json({"seq": seq, "ts": ts, "prev": prev, "data": data}))


class AuditChain:
    """Escritor de la cadena. Seguro entre hilos y entre procesos (flock).
    Al abrir verifica el archivo existente: no se agrega sobre una cadena rota."""

    def __init__(self, path: str, signer: Signer, trusted_keys: dict | None = None):
        self.path = path
        self.signer = signer
        self.trusted = dict(trusted_keys or {})
        self.trusted[signer.kid] = signer.public_key
        self._lock = threading.Lock()
        if os.path.exists(path):
            verify_chain(path, self.trusted)  # lanza si esta rota

    def append(self, data: Any) -> dict:
        # rechaza datos no serializables o enormes antes de tocar el archivo
        if len(canonical_json(data)) > MAX_DOC_BYTES - 1024:
            raise ChainError("Entrada demasiado grande para el registro")
        with self._lock:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                head = _read_head(fd, self.trusted)
                seq = head.seq + 1
                ts = round(time.time(), 6)
                h = _entry_hash(seq, ts, head.hash, data)
                entry = {"seq": seq, "ts": ts, "prev": head.hash, "data": data,
                         "hash": h, "kid": self.signer.kid,
                         "sig": self.signer.sign(DOMAIN_AUDIT, h.encode())}
                line = canonical_json(entry) + b"\n"
                os.write(fd, line)
                os.fsync(fd)
                return entry
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def checkpoint(self) -> str:
        """Punto de control firmado de la cabeza actual. Guardarlo FUERA de
        este servidor permite detectar que alguien borro las ultimas lineas."""
        with open(self.path, "rb") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_SH)
            try:
                head = _read_head(f.fileno(), self.trusted)
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        body = {"seq": head.seq, "hash": head.hash, "ts": round(time.time(), 6)}
        sig = self.signer.sign(DOMAIN_CHECKPOINT, canonical_json(body))
        return canonical_json({"checkpoint": body, "kid": self.signer.kid, "sig": sig}).decode()


def _read_head(fd: int, trusted: dict) -> Head:
    """Lee y verifica la ultima linea completa (rapido). La verificacion
    completa se hace al abrir y con verify_chain()."""
    size = os.lseek(fd, 0, os.SEEK_END)
    if size == 0:
        return Head(-1, GENESIS)
    chunk = min(size, 1 << 20)
    os.lseek(fd, size - chunk, os.SEEK_SET)
    tail = os.read(fd, chunk)
    if not tail.endswith(b"\n"):
        raise ChainError("La ultima linea esta incompleta (escritura interrumpida o manipulacion)")
    last = tail.rstrip(b"\n").rsplit(b"\n", 1)[-1]
    entry = _parse_and_check(last, trusted, where="ultima linea")
    return Head(entry["seq"], entry["hash"])


def _parse_and_check(line: bytes, trusted: dict, where: str) -> dict:
    try:
        e = strict_loads(line)
    except CryptoError as exc:
        raise ChainError(f"{where}: JSON invalido ({exc})") from exc
    if not isinstance(e, dict) or set(e) != _ENTRY_KEYS:
        raise ChainError(f"{where}: campos invalidos")
    if not isinstance(e["seq"], int) or isinstance(e["seq"], bool) or e["seq"] < 0:
        raise ChainError(f"{where}: seq invalido")
    if not isinstance(e["ts"], (int, float)) or isinstance(e["ts"], bool):
        raise ChainError(f"{where}: ts invalido")
    if not isinstance(e["prev"], str) or not isinstance(e["hash"], str):
        raise ChainError(f"{where}: hash invalido")
    if _entry_hash(e["seq"], e["ts"], e["prev"], e["data"]) != e["hash"]:
        raise ChainError(f"{where}: el contenido no coincide con su hash (alterado)")
    pk = trusted.get(e["kid"]) if isinstance(e["kid"], str) else None
    if pk is None:
        raise ChainError(f"{where}: firmado por una clave desconocida")
    try:
        verify(pk, DOMAIN_AUDIT, e["hash"].encode(), e["sig"])
    except CryptoError as exc:
        raise ChainError(f"{where}: firma invalida") from exc
    if canonical_json(e) != line:
        raise ChainError(f"{where}: formato no canonico (posible manipulacion)")
    return e


def iter_entries(path: str, trusted: dict) -> Iterable[dict]:
    """Recorre y verifica toda la cadena, entrada por entrada."""
    prev, expected = GENESIS, 0
    with open(path, "rb") as f:
        data = f.read()
    if data and not data.endswith(b"\n"):
        raise ChainError("La ultima linea esta incompleta")
    for n, line in enumerate(data.split(b"\n")[:-1] if data else []):
        where = f"linea {n + 1}"
        e = _parse_and_check(line, trusted, where)
        if e["seq"] != expected:
            raise ChainError(f"{where}: se esperaba seq {expected} y hay {e['seq']} (borrado, insercion o reorden)")
        if e["prev"] != prev:
            raise ChainError(f"{where}: no enlaza con la entrada anterior")
        prev, expected = e["hash"], expected + 1
        yield e


def verify_chain(path: str, trusted: dict, checkpoint: str | None = None,
                 checkpoint_keys: dict | None = None) -> Head:
    """Verifica la cadena completa. Con un punto de control, tambien detecta
    que se hayan borrado las ultimas entradas o reescrito la historia."""
    head = Head(-1, GENESIS)
    hashes: dict[int, str] = {}
    want = None
    if checkpoint is not None:
        want = _verify_checkpoint(checkpoint, checkpoint_keys or trusted)
    for e in iter_entries(path, trusted):
        head = Head(e["seq"], e["hash"])
        if want is not None and e["seq"] == want["seq"]:
            hashes[e["seq"]] = e["hash"]
    if want is not None:
        if head.seq < want["seq"]:
            raise ChainError(f"Faltan entradas: el punto de control llega a {want['seq']} y el archivo a {head.seq} (recorte)")
        if hashes.get(want["seq"]) != want["hash"]:
            raise ChainError("La historia fue reescrita: no coincide con el punto de control")
    return head


def _verify_checkpoint(token: str, keys: dict) -> dict:
    try:
        doc = strict_loads(token)
    except CryptoError as exc:
        raise ChainError(f"Punto de control ilegible: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"checkpoint", "kid", "sig"}:
        raise ChainError("Punto de control invalido")
    body = doc["checkpoint"]
    if not isinstance(body, dict) or set(body) != {"seq", "hash", "ts"}:
        raise ChainError("Punto de control invalido")
    pk = keys.get(doc["kid"]) if isinstance(doc["kid"], str) else None
    if pk is None:
        raise ChainError("Punto de control firmado por una clave desconocida")
    try:
        verify(pk, DOMAIN_CHECKPOINT, canonical_json(body), doc["sig"])
    except CryptoError as exc:
        raise ChainError("Firma del punto de control invalida") from exc
    return body

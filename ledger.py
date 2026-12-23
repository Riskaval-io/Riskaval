"""
ledger.py -- Topes acumulados por permiso (base de la garantia de dano maximo).

Antes de ejecutar una accion, el agente RESERVA lo que va a consumir
(dinero, datos, tokens) y una accion. La reserva es atomica: si sumar lo
pedido pasa cualquier tope del permiso, se rechaza entera y no se consume
nada. Asi, aunque el agente lance mil peticiones a la vez desde mil
procesos, el total nunca puede pasar el tope firmado.

Reglas:
  - Solo se puede consumir lo que el permiso tiene como tope. Una metrica
    sin tope en el permiso = no permitida (lista cerrada).
  - Si el permiso tiene tope "actions", cada reserva cuenta 1 accion.
  - Montos en enteros de micro-unidades: sin errores de redondeo de float.
  - Cada request_id se usa una sola vez (evita repetir una misma orden).
  - release() devuelve lo no usado de una reserva, una sola vez, y nunca
    mas de lo reservado.
"""
from __future__ import annotations

import math
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal, InvalidOperation

from permits import Permit

MICRO = 1_000_000


class LedgerError(Exception):
    """La reserva no se puede hacer (tope superado, metrica no permitida...)."""


@dataclass(frozen=True)
class Reservation:
    reservation_id: str
    permit_id: str
    amounts: dict  # micro-unidades reservadas
    remaining: dict  # micro-unidades que quedan por metrica


def to_micro(v) -> int:
    if isinstance(v, bool) or not isinstance(v, (int, float, str, Decimal)):
        raise LedgerError(f"Monto invalido: {v!r}")
    if isinstance(v, float) and not math.isfinite(v):
        raise LedgerError("Monto no finito")
    try:
        d = Decimal(str(v))
    except InvalidOperation as exc:
        raise LedgerError(f"Monto invalido: {v!r}") from exc
    if not d.is_finite() or d < 0:
        raise LedgerError("Monto negativo o no finito")
    # redondeo hacia ARRIBA: nunca subestimar el consumo
    m = int((d * MICRO).to_integral_value(rounding=ROUND_CEILING))
    if m > 10**24:
        raise LedgerError("Monto demasiado grande")
    return m


class Ledger:
    def __init__(self, path: str):
        self.path = path
        self._local = threading.local()
        con = self._con()
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS usage (
                permit_id TEXT NOT NULL,
                metric    TEXT NOT NULL,
                used      INTEGER NOT NULL CHECK (used >= 0),
                PRIMARY KEY (permit_id, metric)
            );
            CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS reservations (
                reservation_id TEXT PRIMARY KEY,
                request_id     TEXT NOT NULL UNIQUE,
                permit_id      TEXT NOT NULL,
                amounts        TEXT NOT NULL,
                released       INTEGER NOT NULL DEFAULT 0
            );
            """
        )

        # Identidad de ESTE libro de topes. Si el archivo se pierde (redeploy
        # sin disco) o hay otra copia del servidor, el id cambia: los permisos
        # atados al libro anterior dejan de valer, en vez de empezar de cero.
        con.execute("INSERT OR IGNORE INTO meta(k, v) VALUES ('ledger_id', ?)", (str(uuid.uuid4()),))
        self.ledger_id = con.execute("SELECT v FROM meta WHERE k='ledger_id'").fetchone()[0]

    def _con(self) -> sqlite3.Connection:
        con = getattr(self._local, "con", None)
        if con is None:
            con = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=FULL")
            con.execute("PRAGMA busy_timeout=30000")
            self._local.con = con
        return con

    def reserve(self, permit: Permit, amounts: dict | None = None,
                request_id: str | None = None) -> Reservation:
        if amounts is None:
            amounts = {}
        if not isinstance(amounts, dict):
            raise LedgerError("amounts debe ser un diccionario")
        amounts = dict(amounts)
        if "actions" in amounts:
            raise LedgerError("'actions' se cuenta solo; no se puede pedir")
        want: dict[str, int] = {}
        for metric, value in amounts.items():
            if metric not in permit.caps:
                raise LedgerError(f"El permiso no permite consumir '{metric}'")
            want[metric] = to_micro(value)
        if "actions" in permit.caps:
            want["actions"] = MICRO  # 1 accion
        if not want:
            raise LedgerError("Nada que reservar: el permiso no tiene topes aplicables")
        caps = {m: to_micro(permit.caps[m]) for m in want}
        request_id = request_id or str(uuid.uuid4())
        if not isinstance(request_id, str) or not 0 < len(request_id) <= 128:
            raise LedgerError("request_id invalido")

        con = self._con()
        con.execute("BEGIN IMMEDIATE")
        try:
            used = {}
            for m in want:
                row = con.execute(
                    "SELECT used FROM usage WHERE permit_id=? AND metric=?", (permit.permit_id, m)
                ).fetchone()
                used[m] = row[0] if row else 0
            for m, amt in want.items():
                if used[m] + amt > caps[m]:
                    raise LedgerError(
                        f"Tope '{m}' superado: usado {used[m] / MICRO:g}, pide {amt / MICRO:g}, tope {caps[m] / MICRO:g}"
                    )
            for m, amt in want.items():
                con.execute(
                    "INSERT INTO usage(permit_id, metric, used) VALUES (?,?,?) "
                    "ON CONFLICT(permit_id, metric) DO UPDATE SET used = used + excluded.used",
                    (permit.permit_id, m, amt),
                )
            rid = str(uuid.uuid4())
            con.execute(
                "INSERT INTO reservations(reservation_id, request_id, permit_id, amounts) VALUES (?,?,?,?)",
                (rid, request_id, permit.permit_id, _enc(want)),
            )
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            con.execute("ROLLBACK")
            raise LedgerError("request_id ya usado (orden repetida)") from exc
        except BaseException:
            con.execute("ROLLBACK")
            raise
        remaining = {m: caps[m] - used[m] - want[m] for m in want}
        return Reservation(rid, permit.permit_id, want, remaining)

    def release(self, reservation_id: str, used: dict | None = None) -> dict:
        """Devuelve lo no consumido. `used` = lo que de verdad se gasto
        (micro-unidades no; unidades normales). Sin `used` se devuelve todo,
        excepto la accion, que ya cuenta como intento."""
        con = self._con()
        con.execute("BEGIN IMMEDIATE")
        try:
            row = con.execute(
                "SELECT permit_id, amounts, released FROM reservations WHERE reservation_id=?",
                (reservation_id,),
            ).fetchone()
            if row is None:
                raise LedgerError("Reserva desconocida")
            permit_id, enc, released = row
            if released:
                raise LedgerError("Reserva ya liberada")
            reserved = _dec(enc)
            actual = {m: to_micro(v) for m, v in (used or {}).items()}
            refund = {}
            for m, amt in reserved.items():
                if m == "actions":
                    continue
                spent = actual.get(m, 0)
                if spent > amt:
                    raise LedgerError(f"Consumo real de '{m}' mayor que lo reservado")
                refund[m] = amt - spent
            for m in actual:
                if m not in reserved:
                    raise LedgerError(f"'{m}' no estaba reservado")
            for m, r in refund.items():
                if r:
                    con.execute(
                        "UPDATE usage SET used = used - ? WHERE permit_id=? AND metric=?",
                        (r, permit_id, m),
                    )
            con.execute("UPDATE reservations SET released=1 WHERE reservation_id=?", (reservation_id,))
            con.execute("COMMIT")
            return {m: r / MICRO for m, r in refund.items()}
        except BaseException:
            con.execute("ROLLBACK")
            raise

    def usage(self, permit_id: str) -> dict:
        rows = self._con().execute(
            "SELECT metric, used FROM usage WHERE permit_id=?", (permit_id,)
        ).fetchall()
        return {m: u / MICRO for m, u in rows}


def _enc(d: dict) -> str:
    return ";".join(f"{k}={v}" for k, v in sorted(d.items()))


def _dec(s: str) -> dict:
    return {k: int(v) for k, v in (p.split("=") for p in s.split(";") if p)}

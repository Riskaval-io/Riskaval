"""
test_integration_calibrator.py -- Prueba la integracion REAL entre
PolicyEngine y AuthorityCalibrator (no el modulo aislado, sino conectados
como se usan en produccion). Contra el YAML de ejemplo real del repo,
con un calibrador de verdad.

El test mas importante de este archivo es
test_calibrator_bug_fails_closed_not_crash: prueba que si el calibrador
lanza una excepcion (bug, dato corrupto), evaluate() BLOQUEA la accion
en vez de propagar la excepcion hacia quien lo llama -- la garantia
fail-closed tiene que sostenerse tambien para este componente nuevo,
no solo para las reglas del YAML.
"""
import tempfile
import unittest
from datetime import datetime, time as dtime
from zoneinfo import ZoneInfo

import yaml

from audit_schema import ActionType, Decision, MarketContext, RiskState
from authority_calibrator import AuthorityCalibrator
from policy_engine import PolicyEngine

NY = ZoneInfo("America/New_York")


def _base_config_dict():
    """Config minima valida, sin la regla de calibrated_authority --
    se agrega por test segun lo que cada uno necesita probar."""
    return {
        "account_id": "test-integration",
        "rules": {
            "max_daily_loss": -800,
            "max_weekly_loss": -2000,
            "max_contracts": 5,
            "trading_window": {"start": "00:00", "end": "23:50"},
            "news_blackout_minutes": 20,
        },
        "block": [],
        "log": [],
    }


def _write_yaml(config_dict) -> str:
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8")
    yaml.safe_dump(config_dict, f)
    f.close()
    return f.name


def _market_context():
    return MarketContext(
        timestamp=datetime(2026, 8, 8, 14, 0, tzinfo=NY),
        instrument="MNQ1!", price=20000.0, atr=25.0,
    )


def _risk_state(open_contracts=0):
    return RiskState(daily_pnl=0, weekly_pnl=0, open_contracts=open_contracts, account_equity=50_000)


class BrokenCalibrator:
    """Simula un calibrador con un bug real -- lanza excepcion siempre."""
    def calibrate(self, outcome_history):
        raise RuntimeError("bug simulado: calibracion corrupta")


class TestCalibratorSinReglaYAML(unittest.TestCase):
    """Sin regla de bloqueo que use calibrated_authority, la calibracion
    debe seguir calculandose y quedar disponible en el AuditEntry, sin
    afectar la decision (approve/log/block) de ninguna otra regla."""

    def test_calibration_detail_presente_en_auditentry(self):
        path = _write_yaml(_base_config_dict())
        calib = AuthorityCalibrator(base_authority=400, floor=400, capacity=50_000, min_sample_size=30)
        engine = PolicyEngine(path, authority_calibrator=calib)

        historial = [800.0] * 35 + [-400.0] * 15  # 50 resultados, mezcla
        entry = engine.evaluate(
            action_type=ActionType.OPEN_POSITION,
            proposed_params={"contracts": 1},
            market_context=_market_context(),
            risk_state=_risk_state(),
            agent_id="test-agent",
            outcome_history=historial,
        )
        self.assertEqual(entry.decision, Decision.APPROVED)
        self.assertIsNotNone(entry.calibration_detail)
        self.assertTrue(entry.calibration_detail.is_calibrated)


class TestReglaDeCalibracionBloquea(unittest.TestCase):
    """Con la regla nueva activa, una orden que pide mas autoridad de
    la calibrada SI debe bloquearse -- esta es la prueba de que el
    policy engine ahora participa en la calibracion, no solo la refleja."""

    def test_orden_excede_autoridad_calibrada_se_bloquea(self):
        config = _base_config_dict()
        config["block"].append({
            "action": "open_position",
            "condition": "authority_is_calibrated and params.get('contracts', 0) * 400 > calibrated_authority * 1.5",
            "reason": "Excede autoridad calibrada por track record reciente",
        })
        path = _write_yaml(config)

        # Track record deliberadamente malo -> autoridad calibrada baja (floor)
        calib = AuthorityCalibrator(
            base_authority=400, floor=400, capacity=50_000,
            kelly_fraction=0.50, min_sample_size=30, probe_fraction=0.10,
        )
        engine = PolicyEngine(path, authority_calibrator=calib)
        historial_malo = [100.0] * 5 + [-1000.0] * 45  # 50 resultados, mayoria perdedora

        entry = engine.evaluate(
            action_type=ActionType.OPEN_POSITION,
            proposed_params={"contracts": 2},  # 2 contratos * $400 = $800, muy por encima del floor calibrado
            market_context=_market_context(),
            risk_state=_risk_state(),
            agent_id="test-agent",
            outcome_history=historial_malo,
        )
        self.assertEqual(entry.decision, Decision.BLOCKED)
        self.assertIn("autoridad calibrada", entry.reason.lower())

    def test_orden_dentro_de_autoridad_calibrada_se_aprueba(self):
        config = _base_config_dict()
        config["block"].append({
            "action": "open_position",
            "condition": "authority_is_calibrated and params.get('contracts', 0) * 400 > calibrated_authority * 1.5",
            "reason": "Excede autoridad calibrada por track record reciente",
        })
        path = _write_yaml(config)

        calib = AuthorityCalibrator(base_authority=400, floor=400, capacity=50_000, min_sample_size=30)
        engine = PolicyEngine(path, authority_calibrator=calib)
        historial_bueno = [800.0] * 35 + [-400.0] * 15

        entry = engine.evaluate(
            action_type=ActionType.OPEN_POSITION,
            proposed_params={"contracts": 1},
            market_context=_market_context(),
            risk_state=_risk_state(),
            agent_id="test-agent",
            outcome_history=historial_bueno,
        )
        self.assertEqual(entry.decision, Decision.APPROVED)

    def test_sin_muestra_suficiente_la_regla_no_bloquea(self):
        """authority_is_calibrated=False -> la condicion nunca evalua
        calibrated_authority (short-circuit de 'and'), la regla no
        aplica, y un motor NUEVO puede seguir operando mientras junta
        historial -- no queda bloqueado desde el dia uno."""
        config = _base_config_dict()
        config["block"].append({
            "action": "open_position",
            "condition": "authority_is_calibrated and params.get('contracts', 0) * 400 > calibrated_authority * 1.5",
            "reason": "Excede autoridad calibrada por track record reciente",
        })
        path = _write_yaml(config)

        calib = AuthorityCalibrator(base_authority=400, floor=400, capacity=50_000, min_sample_size=30)
        engine = PolicyEngine(path, authority_calibrator=calib)

        entry = engine.evaluate(
            action_type=ActionType.OPEN_POSITION,
            proposed_params={"contracts": 5},  # pediria mucho, pero sin muestra la regla no aplica
            market_context=_market_context(),
            risk_state=_risk_state(),
            agent_id="test-agent",
            outcome_history=[800.0, -400.0, 800.0],  # solo 3 resultados, muy por debajo de min_sample_size
        )
        self.assertEqual(entry.decision, Decision.APPROVED)


class TestFailClosedConCalibradorRoto(unittest.TestCase):
    """EL TEST MAS IMPORTANTE de este archivo: si authority_calibrator
    tiene un bug real y lanza una excepcion, evaluate() debe BLOQUEAR,
    nunca dejar que la excepcion se propague hacia Ejecutor.entrar().
    Con dinero real en juego, esto es la diferencia entre "una entrada
    se bloquea de mas por seguridad" y "el motor completo crashea a
    mitad de una entrada en produccion"."""

    def test_calibrator_bug_fails_closed_not_crash(self):
        path = _write_yaml(_base_config_dict())
        engine = PolicyEngine(path, authority_calibrator=BrokenCalibrator())

        # No debe lanzar excepcion -- debe devolver un AuditEntry BLOCKED.
        try:
            entry = engine.evaluate(
                action_type=ActionType.OPEN_POSITION,
                proposed_params={"contracts": 1},
                market_context=_market_context(),
                risk_state=_risk_state(),
                agent_id="test-agent",
                outcome_history=[800.0, -400.0] * 20,
            )
        except Exception as exc:
            self.fail(f"evaluate() propago una excepcion en vez de fail-closed: {exc}")

        self.assertEqual(entry.decision, Decision.BLOCKED)
        self.assertIn("bug simulado", entry.reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
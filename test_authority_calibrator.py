"""
test_authority_calibrator.py -- Pruebas con datos SINTETICOS, cero
conexion a KMT ni a ninguna cuenta real. El objetivo es demostrar,
de forma verificable, que la autoridad calibrada:
  1. No se calibra (usa base_authority) con muestra insuficiente.
  2. Se EXPANDE con un track record fuerte y sostenido.
  3. Se CONTRAE cuando el track record reciente se deteriora --
     incluso si el historial completo sigue siendo bueno, porque la
     ventana movil pesa lo reciente, no todo el historico.
  4. Nunca cae por debajo del piso ni supera el techo, sin importar
     que tan extremo sea el track record.
"""
import unittest

from authority_calibrator import AuthorityCalibrator


def racha(n_exitos, n_fallos, ganancia=800, perdida=-400):
    """Genera una secuencia intercalada simple de resultados sinteticos."""
    resultado = []
    e, f = 0, 0
    while e < n_exitos or f < n_fallos:
        if e < n_exitos:
            resultado.append(ganancia)
            e += 1
        if f < n_fallos:
            resultado.append(perdida)
            f += 1
    return resultado


class TestMuestraInsuficiente(unittest.TestCase):
    def test_menos_del_minimo_usa_base(self):
        calib = AuthorityCalibrator(
            base_authority=400, floor=400, capacity=50_000, min_sample_size=30
        )
        historial = racha(10, 5)  # 15 resultados, menos que min_sample_size
        r = calib.calibrate(historial)
        self.assertFalse(r.is_calibrated)
        self.assertEqual(r.calibrated_authority, 400)
        self.assertEqual(r.sample_size, 15)


class TestExpansionConTrackRecordFuerte(unittest.TestCase):
    def test_track_record_fuerte_expande_autoridad(self):
        calib = AuthorityCalibrator(
            base_authority=400, floor=400, capacity=50_000,
            kelly_fraction=0.50, min_sample_size=30, window=50,
            ceiling_fraction=0.02,
        )
        # 70% win rate, ratio ganancia/perdida 2:1 -- track record solido
        historial = racha(35, 15, ganancia=800, perdida=-400)
        r = calib.calibrate(historial)
        self.assertTrue(r.is_calibrated)
        self.assertGreater(r.calibrated_authority, 400)
        self.assertGreater(r.raw_kelly, 0)
        self.assertAlmostEqual(r.win_rate, 35 / 50, places=2)


class TestContraccionConDeterioroReciente(unittest.TestCase):
    def test_racha_de_perdidas_reciente_contrae_autoridad(self):
        calib = AuthorityCalibrator(
            base_authority=400, floor=400, capacity=50_000,
            kelly_fraction=0.50, min_sample_size=30, window=50,
            ceiling_fraction=0.02, probe_fraction=0.25,
        )
        # Historial largo y bueno, pero la VENTANA reciente (window=50)
        # esta dominada por una racha mala reciente -- la ventana movil
        # debe pesar lo reciente, no el historico completo.
        historial_bueno_viejo = racha(60, 20, ganancia=800, perdida=-400)  # 80 resultados viejos, buenos
        racha_mala_reciente = [-400] * 40 + [800] * 10  # ultimos 50: solo 20% win rate
        historial_completo = historial_bueno_viejo + racha_mala_reciente

        r_bueno = calib.calibrate(historial_bueno_viejo)
        r_deteriorado = calib.calibrate(historial_completo)

        self.assertLess(
            r_deteriorado.calibrated_authority,
            r_bueno.calibrated_authority,
            "La autoridad deberia contraerse cuando la ventana reciente empeora, "
            "sin importar que el historico completo sea bueno",
        )

    def test_kelly_no_positivo_cae_a_fraccion_de_sondeo(self):
        calib = AuthorityCalibrator(
            base_authority=400, floor=400, capacity=50_000,
            kelly_fraction=0.50, min_sample_size=30, window=50,
            probe_fraction=0.25,
        )
        # Track record malo: 20% win rate, ratio 1:1 -- Kelly claramente negativo
        historial = racha(10, 40, ganancia=400, perdida=-400)
        r = calib.calibrate(historial)
        self.assertTrue(r.is_calibrated)
        self.assertLessEqual(r.adjusted_kelly, 0)
        self.assertEqual(r.calibrated_authority, max(400 * 0.25, 400))  # floor domina aqui


class TestPisoYTecho(unittest.TestCase):
    def test_nunca_cae_bajo_el_piso(self):
        calib = AuthorityCalibrator(
            base_authority=1000, floor=400, capacity=50_000,
            kelly_fraction=0.50, min_sample_size=30, probe_fraction=0.10,
        )
        historial = racha(5, 45, ganancia=100, perdida=-1000)  # pesimo track record
        r = calib.calibrate(historial)
        self.assertGreaterEqual(r.calibrated_authority, 400)

    def test_nunca_supera_el_techo(self):
        calib = AuthorityCalibrator(
            base_authority=400, floor=400, capacity=50_000,
            kelly_fraction=1.0, min_sample_size=30, ceiling_fraction=0.02,
        )
        # Track record extremadamente bueno -- Kelly completo, sin fraccionar
        historial = racha(48, 2, ganancia=2000, perdida=-100)
        r = calib.calibrate(historial)
        self.assertLessEqual(r.calibrated_authority, 50_000 * 0.02)

    def test_sin_mezcla_de_exitos_y_fallos_usa_base(self):
        calib = AuthorityCalibrator(
            base_authority=400, floor=400, capacity=50_000, min_sample_size=30
        )
        historial = [800] * 40  # solo exitos, Kelly no definido
        r = calib.calibrate(historial)
        self.assertFalse(r.is_calibrated)
        self.assertEqual(r.calibrated_authority, 400)


class TestValidacionDeParametros(unittest.TestCase):
    def test_floor_mayor_a_base_lanza_error(self):
        with self.assertRaises(ValueError):
            AuthorityCalibrator(base_authority=100, floor=500, capacity=50_000)

    def test_kelly_fraction_fuera_de_rango_lanza_error(self):
        with self.assertRaises(ValueError):
            AuthorityCalibrator(base_authority=400, floor=400, capacity=50_000, kelly_fraction=1.5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
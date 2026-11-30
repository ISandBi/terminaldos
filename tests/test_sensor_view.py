import unittest

import sensor_view


SAMPLE = """[sensor] capturando en eth0, ventanas de 1.0 s
12:56:32 ALERTA nivel=Crítico atipicos=35.0% origenes=172.16.0.1, 192.168.10.15 paquetes_ventana=8123
basura que no debe leerse
12:56:33 ALERTA nivel=Elevado atipicos=12.5% origenes=172.16.0.1 paquetes_ventana=7001
[sensor] capturando en eth0, ventanas de 1.0 s
"""


class TestSensorView(unittest.TestCase):
    def test_parse_alerts_reads_only_alert_lines(self):
        df = sensor_view.parse_alerts(SAMPLE)
        self.assertEqual(len(df), 2)
        self.assertEqual(list(df.columns), sensor_view.COLUMNS)
        self.assertEqual(df.iloc[0]["Nivel"], "Crítico")
        self.assertAlmostEqual(df.iloc[0]["Orígenes atípicos (%)"], 35.0)
        self.assertEqual(df.iloc[1]["Paquetes en ventana"], 7001)

    def test_last_status_returns_most_recent_sensor_line(self):
        self.assertEqual(sensor_view.last_status(SAMPLE), "[sensor] capturando en eth0, ventanas de 1.0 s")

    def test_empty_text_gives_empty_table(self):
        df = sensor_view.parse_alerts("")
        self.assertTrue(df.empty)
        self.assertEqual(list(df.columns), sensor_view.COLUMNS)

    def test_missing_file(self):
        from pathlib import Path
        status, df, exists = sensor_view.read_log(Path("no_existe_alertas.log"))
        self.assertIsNone(status)
        self.assertFalse(exists)
        self.assertTrue(df.empty)


if __name__ == "__main__":
    unittest.main()

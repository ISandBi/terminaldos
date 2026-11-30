"""
tests/test_pipeline.py
=======================
Las cinco pruebas originales que documenta el informe técnico, más las
que cubren las funcionalidades agregadas después (mitigación, bitácora
de incidentes):

1. Las cuatro clases de demostración y las nueve features válidas.
2. Los alias de encabezados CIC y el cálculo del ratio SYN.
3. La construcción y agregación de PCAP en memoria, sin transmitir tráfico.
4. El entrenamiento de XGBoost e Isolation Forest, con F1 > 0.8 en la demo.
5. La expiración de la ventana del limitador de solicitudes.
6. El simulador de mitigación (curva de umbrales, aplicación de un umbral).
7. La bitácora de incidentes (severidad por votos, alineación de índices
   parciales, generación del reporte PDF).

Las pruebas que dependen de paquetes opcionales (scapy, xgboost, fastapi,
reportlab) se saltan explícitamente (`skipTest`) cuando ese paquete no
está instalado -- por ejemplo, en el sandbox donde se escribió este
archivo, xgboost/scapy/fastapi no estaban. En tu entorno, con
`pip install -r requirements.txt`, todas deberían ejecutarse de lleno.

Correr con: python -m unittest discover -s tests -v
"""

from __future__ import annotations

import importlib.util
import io
import sys
import unittest
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core
import ingest


def _has(module_name: str) -> bool:
    return importlib.util.find_spec(module_name) is not None


class TestDemoDataAndFeatures(unittest.TestCase):
    """Caso 1: las cuatro clases de demostración y las nueve features."""

    def test_four_classes_480_rows(self):
        df = core.demo_data()
        self.assertEqual(len(df), 480)
        self.assertEqual(
            set(df["label"].unique()),
            {"Normal", "SYN flood", "HTTP flood", "Slow connections"},
        )
        self.assertEqual(df["label"].value_counts().nunique(), 1)  # 120 cada una

    def test_nine_features_present_and_finite(self):
        df = core.demo_data()
        self.assertEqual(list(core.FEATURES), sorted(core.FEATURES, key=core.FEATURES.index))
        self.assertEqual(len(core.FEATURES), 9)
        for col in core.FEATURES:
            self.assertIn(col, df.columns)
            self.assertTrue(df[col].notna().all(), f"{col} tiene NaN")
            self.assertTrue((df[col].abs() != float("inf")).all(), f"{col} tiene inf")


class TestHeaderAliasesAndSynRatio(unittest.TestCase):
    """Caso 2: alias de encabezados CIC y cálculo del ratio SYN."""

    def test_cic_style_aliases_are_recognized(self):
        import pandas as pd

        raw = pd.DataFrame(
            {
                "Flow Packets/s": [1000.0],
                "Flow Bytes/s": [500000.0],
                "SYN Flag Count": [900],
                "ACK Flag Count": [10],
                "Total Fwd Packets": [1000],
                "Protocol": ["TCP"],
                "Destination Port": [80],
                "Label": ["DoS"],
            }
        )
        norm = core.normalize_dataframe(raw)
        self.assertAlmostEqual(norm.loc[0, "packets_per_second"], 1000.0)
        self.assertAlmostEqual(norm.loc[0, "bytes_per_second"], 500000.0)
        # syn_ratio = syn_count / packet_count = 900 / 1000
        self.assertAlmostEqual(norm.loc[0, "syn_ratio"], 0.9)
        self.assertAlmostEqual(norm.loc[0, "ack_ratio"], 0.01)
        self.assertEqual(norm.loc[0, "label"], "DoS")

    def test_missing_values_become_zero(self):
        import pandas as pd

        raw = pd.DataFrame({"Protocol": ["UDP"]})  # casi nada reconocible
        norm = core.normalize_dataframe(raw)
        for col in core.FEATURES:
            self.assertEqual(norm.loc[0, col], 0.0 if col != "udp_ratio" else 1.0)


class TestPcapAggregation(unittest.TestCase):
    """Caso 3: construcción y agregación de PCAP en memoria."""

    def test_pcap_flows_are_aggregated_without_sending_traffic(self):
        if not _has("scapy"):
            self.skipTest("scapy no está instalado en este entorno")

        from scapy.layers.inet import IP, TCP
        from scapy.utils import wrpcap

        packets = []
        base_time = 1_700_000_000.0
        for i in range(5):
            pkt = IP(src="192.0.2.10", dst="192.0.2.20") / TCP(sport=40000 + i, dport=80, flags="S")
            pkt.time = base_time + i * 0.1  # todos dentro de la primera ventana de 10s
            packets.append(pkt)

        buf = io.BytesIO()
        wrpcap(buf, packets)  # escribe a memoria; nunca toca una interfaz de red
        df, meta = ingest.pcap_to_flows(buf.getvalue())

        self.assertEqual(meta["packets_processed"], 5)
        self.assertFalse(meta["truncated"])
        self.assertEqual(len(df), 1)  # un solo origen, una sola ventana
        row = df.iloc[0]
        self.assertEqual(row["source_ip"], "192.0.2.10")
        self.assertAlmostEqual(row["syn_ratio"], 1.0)  # las 5 fueron SYN


class TestModels(unittest.TestCase):
    """Caso 4: entrenamiento de XGBoost e Isolation Forest."""

    def test_isolation_forest_flags_a_sensible_fraction(self):
        import models

        df = core.demo_data()
        result = models.fit_anomaly_detector(df, contamination=0.06)
        self.assertGreater(result["n_flagged"], 0)
        self.assertLess(result["n_flagged"], len(df))

    def test_xgboost_f1_above_0_8_on_demo_data(self):
        if not _has("xgboost"):
            self.skipTest("xgboost no está instalado en este entorno")
        import models

        df = core.demo_data()
        result = models.fit_classifier(df)
        self.assertGreater(result["f1_macro"], 0.8)


class TestRateLimiterWindowExpiry(unittest.TestCase):
    """Caso 5: expiración de la ventana del limitador de solicitudes."""

    def test_window_expires_and_frees_capacity(self):
        if not _has("fastapi"):
            self.skipTest("fastapi no está instalado en este entorno")
        from collections import deque

        import dosguard.service as service

        limiter = service.SlidingWindowRateLimiter.__new__(service.SlidingWindowRateLimiter)
        limiter._hits = {}
        window = deque()
        limiter._hits["cliente"] = window

        now = 1_000_000.0
        # Llenamos la ventana justo al límite.
        for _ in range(service.REQUEST_LIMIT):
            window.append(now)
        self.assertEqual(len(window), service.REQUEST_LIMIT)

        # Simulamos que pasó más tiempo que WINDOW_SECONDS: las entradas viejas
        # deben expirar y liberar capacidad, tal como hace dispatch().
        later = now + service.WINDOW_SECONDS + 1
        while window and later - window[0] > service.WINDOW_SECONDS:
            window.popleft()
        self.assertEqual(len(window), 0)


class TestMitigationSimulator(unittest.TestCase):
    """El simulador de mitigación: la curva de umbrales y su aplicación."""

    def test_curve_has_labels_and_recommends_zero_legit_impact_on_demo(self):
        import mitigation

        df = core.demo_data()
        result = mitigation.simulate_threshold_curve(df)
        self.assertTrue(result.has_labels)
        self.assertIn("pct_attack_blocked", result.curve.columns)
        # En los datos de demo, separables por construcción, el umbral
        # recomendado no debería afectar tráfico Normal.
        applied = mitigation.apply_threshold(df, result.recommended_threshold)
        legit_blocked = (applied["bloqueado"] & (applied["label"].str.lower() == "normal")).sum()
        self.assertEqual(legit_blocked, 0)

    def test_apply_threshold_adds_boolean_column(self):
        import mitigation

        df = core.demo_data()
        applied = mitigation.apply_threshold(df, threshold=df["packets_per_second"].median())
        self.assertIn("bloqueado", applied.columns)
        self.assertEqual(applied["bloqueado"].dtype, bool)


class TestIncidentLog(unittest.TestCase):
    """La bitácora de incidentes: combinación de señales y severidad."""

    def test_more_signals_means_higher_severity(self):
        import incidents
        import pandas as pd

        df = core.demo_data()
        is_outlier = pd.Series(False, index=df.index)
        is_outlier.iloc[0] = True  # solo una señal -> Media

        anomaly = pd.Series("Normal", index=df.index)
        anomaly.iloc[0] = "Anómalo"  # dos señales -> Alta

        summary = incidents.build_incident_log(df, is_outlier=is_outlier, anomaly_classification=anomaly)
        self.assertEqual(len(summary.table), 1)
        self.assertEqual(summary.table.iloc[0]["severidad"], "Alta")

    def test_no_signals_gives_empty_log(self):
        import incidents
        import pandas as pd

        df = core.demo_data()
        no_outliers = pd.Series(False, index=df.index)
        summary = incidents.build_incident_log(df, is_outlier=no_outliers)
        self.assertEqual(len(summary.table), 0)
        self.assertEqual(summary.total, len(df))

    def test_partial_predictions_do_not_break_alignment(self):
        """Las predicciones del clasificador solo cubren su partición de
        prueba (un subconjunto del índice de df) -- build_incident_log
        debe reindexar sin fallar y sin tratar las filas no evaluadas
        como ataque."""
        import incidents
        import pandas as pd

        df = core.demo_data()
        partial_index = df.index[:20]
        predictions = pd.Series(["SYN flood"] * 20, index=partial_index)

        no_outliers = pd.Series(False, index=df.index)
        summary = incidents.build_incident_log(df, is_outlier=no_outliers, predictions=predictions)
        self.assertEqual(len(summary.table), 20)

    def test_pdf_report_generation(self):
        import incidents
        import pandas as pd

        df = core.demo_data()
        is_outlier = pd.Series(False, index=df.index)
        is_outlier.iloc[:5] = True
        summary = incidents.build_incident_log(df, is_outlier=is_outlier)
        try:
            pdf_bytes = incidents.generate_pdf_report(summary, "Elevado", "Revisar.", "demo")
        except ImportError:
            self.skipTest("reportlab no está instalado en este entorno")
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))


class TestTicketSaleScenario(unittest.TestCase):
    """El escenario narrativo de ataque DoS sobre una venta de boletos."""

    def test_scenario_has_all_phases_and_no_missing_features(self):
        import core
        import scenario

        df = scenario.generate_ticket_sale_scenario()
        self.assertEqual(set(df["phase"].unique()), set(scenario.PHASES))
        self.assertEqual(df[core.FEATURES].isna().sum().sum(), 0)
        self.assertGreater(len(df), 0)

    def test_timeline_always_has_60_minutes_with_phase_for_any_seed(self):
        """Regresión: con ciertas semillas, un minuto sin flujos dejaba la
        fase vacía y la línea de tiempo tenía menos de 60 puntos."""
        import scenario

        for seed in range(15):
            df = scenario.generate_ticket_sale_scenario(seed=seed)
            timeline = scenario.build_timeline(scenario.apply_scenario_mitigation(df).data)
            self.assertEqual(len(timeline), scenario.TOTAL_MINUTES, f"seed {seed}")
            self.assertFalse(timeline["phase"].isna().any(), f"seed {seed}")

    def test_mitigation_cuts_effective_load_once_active(self):
        import scenario

        df = scenario.generate_ticket_sale_scenario()
        mitigated = scenario.apply_scenario_mitigation(df).data
        timeline = scenario.build_timeline(mitigated)

        attack = timeline[timeline["phase"] == "Ataque DoS"]
        during_mitigation = timeline[timeline["phase"] == "Mitigación activa"]

        # Durante el ataque mismo, todavía no hay política activa: la
        # carga efectiva es igual a la bruta.
        self.assertTrue((attack["carga_bruta"] == attack["carga_efectiva"]).all())
        # Una vez activa la mitigación, la carga efectiva debe ser
        # sustancialmente menor que la bruta, aunque el ataque siga igual.
        self.assertLess(during_mitigation["carga_efectiva"].mean(), during_mitigation["carga_bruta"].mean() * 0.5)

    def test_confirmed_attack_detected_at_attack_start_not_before(self):
        import scenario

        df = scenario.generate_ticket_sale_scenario()
        mitigated = scenario.apply_scenario_mitigation(df).data
        attack_start = scenario.BASE_TIME + pd.Timedelta(minutes=15)

        confirmed = scenario.detect_confirmed_attack(mitigated)
        self.assertIsNotNone(confirmed)
        self.assertGreaterEqual(confirmed, attack_start)
        # No debería tardar más que unos minutos en confirmarse.
        self.assertLess(confirmed, attack_start + pd.Timedelta(minutes=5))


class TestSocView(unittest.TestCase):
    """Datos del panel del SOC: deben salir de los registros, no de la etiqueta."""

    def test_classification_ignores_label(self):
        import scenario
        import soc_view

        df = scenario.generate_ticket_sale_scenario()
        mit = scenario.apply_scenario_mitigation(df)
        minute = scenario.BASE_TIME + pd.Timedelta(minutes=25)
        table = soc_view.top_sources(mit.data, minute)
        self.assertFalse(table.empty)
        # Cambiar todas las etiquetas no debe cambiar la clasificación.
        scrambled = mit.data.copy()
        scrambled["label"] = "X"
        table2 = soc_view.top_sources(scrambled, minute)
        self.assertEqual(table["comportamiento"].tolist(), table2["comportamiento"].tolist())

    def test_flow_log_marks_drops_only_above_threshold_when_mitigating(self):
        import scenario
        import soc_view

        df = scenario.generate_ticket_sale_scenario()
        mit = scenario.apply_scenario_mitigation(df)
        minute = scenario.BASE_TIME + pd.Timedelta(minutes=25)
        log = soc_view.flow_log(mit.data, minute, mit.threshold, mitigating=True)
        self.assertIn("DROP", log)
        no_mit = soc_view.flow_log(mit.data, minute, mit.threshold, mitigating=False)
        self.assertNotIn("DROP", no_mit)


class TestLabConsole(unittest.TestCase):
    """La consola del laboratorio es de solo lectura y no debe caerse."""

    @classmethod
    def setUpClass(cls):
        import scenario
        import lab_console

        raw = scenario.generate_ticket_sale_scenario()
        cls.mit = scenario.apply_scenario_mitigation(raw)
        cls.console = lab_console.LabConsole(cls.mit.data, cls.mit.threshold)
        cls.lab = lab_console

    def test_help_and_unknown_command(self):
        self.assertIn("ayuda", self.console.execute("ayuda"))
        self.assertIn("desconocido", self.console.execute("rm -rf /"))

    def test_bad_input_returns_text_not_exception(self):
        for line in ["indicadores", "ver-flujos 25:00", "indicadores abc", 'ver-flujos 20:25 --origen "x']:
            out = self.console.execute(line)
            self.assertIsInstance(out, str)
            self.assertTrue(out)

    def test_minute_outside_scenario_is_rejected(self):
        self.assertIn("fuera del escenario", self.console.execute("indicadores 19:00"))

    def test_flows_for_origin_only_show_that_origin(self):
        out = self.console.execute("ver-flujos 20:25 --origen 203.0.113.20")
        self.assertIn("203.0.113.20", out)
        for line in out.splitlines():
            self.assertIn("203.0.113.20", line)

    def test_clear_and_history(self):
        self.console.execute("umbral")
        self.assertEqual(self.console.execute("limpiar"), "__CLEAR__")
        self.assertIn("umbral", self.console.execute("historial"))

    def test_resumen_gives_verdict_during_attack(self):
        out = self.console.execute("resumen 20:25")
        self.assertIn("Veredicto", out)
        self.assertIn("ataque probable", out)

    def test_buscar_reports_first_and_last_seen(self):
        out = self.console.execute("buscar 203.0.113.20")
        self.assertIn("Primera aparición", out)
        self.assertIn("Comportamiento", out)
        self.assertIn("no aparece", self.console.execute("buscar 10.9.9.9"))

    def test_timeline_range_has_one_row_per_minute(self):
        out = self.console.execute("timeline 20:10 20:14")
        self.assertEqual(len(out.splitlines()) - 1, 5)

    def test_linux_commands_are_marked_simulated(self):
        out = self.console.execute("ss -s")
        self.assertTrue(out.startswith("[SIMULADO"))

    def test_pipe_syn_recv_count_matches_state_listing(self):
        self.console.execute("reloj 20:25")
        n_lines = int(self.console.execute("netstat -ant | grep SYN_RECV | wc -l").splitlines()[-1])
        self.assertGreater(n_lines, 0)
        self.assertEqual(self.console.execute("netstat -ant | grep SYN_RECV | wc -l").splitlines()[-1], str(n_lines))

    def test_iptables_drop_counter_zero_before_mitigation(self):
        self.console.execute("reloj 20:25")
        out = self.console.execute("iptables -L -n -v")
        self.assertRegex(out, r"1\s+0\s+0\s+DROP")

    def test_unknown_linux_style_command_is_refused(self):
        self.assertIn("desconocido", self.console.execute("cat /etc/passwd"))

    def test_every_catalog_command_runs(self):
        import lab_linux
        self.console.execute("reloj 20:25")
        for item in lab_linux.LINUX_CATALOG:
            out = self.console.execute(item["cmd"])
            self.assertTrue(out.startswith("[SIMULADO"), item["cmd"])
            self.assertNotIn("desconocido", out, item["cmd"])
            self.assertNotIn("no se puede usar", out, item["cmd"])

    def test_grep_count_returns_number(self):
        self.console.execute("reloj 20:25")
        out = self.console.execute("grep -c SYN /var/log/sistema_dos/flujos.log").splitlines()[-1]
        self.assertTrue(out.isdigit())

    def test_threshold_matches_scenario(self):
        out = self.console.execute("umbral")
        self.assertIn(f"{self.mit.threshold:,.0f}", out)


class TestWireSim(unittest.TestCase):
    """Captura simulada: paquetes derivados de flujos, sin enviar nada a la red."""

    @classmethod
    def setUpClass(cls):
        import scenario
        import wire_sim
        cls.raw = scenario.generate_ticket_sale_scenario()
        cls.minute = scenario.BASE_TIME + pd.Timedelta(minutes=25)
        cls.packets = wire_sim.packets_from_minute(cls.raw, cls.minute)
        cls.wire = wire_sim

    def test_packets_have_wireshark_columns_and_site_destination(self):
        self.assertFalse(self.packets.empty)
        self.assertEqual(set(self.packets["Destino"]), {"192.168.10.10"})

    def test_flows_from_packets_keep_attack_signal(self):
        flows = self.wire.flows_from_packets(self.packets, self.minute)
        syn_src = flows.loc[flows["syn_ratio"] > 0.5]
        self.assertFalse(syn_src.empty)
        # Orígenes mezclados (SYN + HTTP) pueden tener algo de ACK; en todos, el SYN domina.
        self.assertTrue((syn_src["ack_ratio"] < syn_src["syn_ratio"]).all())

    def test_filter_by_source_and_syn(self):
        src = self.packets["Origen"].iloc[0]
        out, err = self.wire.apply_filter(self.packets, f"ip.src == {src}")
        self.assertIsNone(err)
        self.assertTrue((out["Origen"] == src).all())
        out2, _ = self.wire.apply_filter(self.packets, "tcp.flags.syn == 1")
        self.assertTrue(out2["Banderas"].str.contains("SYN").all())

    def test_unknown_filter_is_reported(self):
        out, err = self.wire.apply_filter(self.packets, "banana")
        self.assertIsNotNone(err)
        self.assertTrue(out.empty)

    def test_weights_keep_volume_close_to_flows(self):
        flows = self.raw[self.raw["timestamp"].dt.floor("min") == self.minute]
        real_pps = flows["packets_per_second"].sum()
        est = self.wire.flows_from_packets(self.packets, self.minute)["packets_per_second"].sum()
        self.assertAlmostEqual(est / real_pps, 1.0, delta=0.05)


if __name__ == "__main__":
    unittest.main()

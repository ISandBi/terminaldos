"""
app.py
======
Consola de seguridad de sistema_dos. Cuatro módulos en la navegación lateral:

- Centro de operaciones: vista técnica para analistas del SOC (ocho pestañas:
  Panorama, Distribución, Modelos, Mitigación, Incidentes, Servicio API,
  Topología y Datos).
- Resumen ejecutivo: una sola pantalla en lenguaje llano para la gerencia,
  con reporte en PDF.
- Análisis de paquetes: captura simulada con el mismo diseño de Wireshark
  (lista, detalle y bytes). El detector usa exactamente esos paquetes.
- Laboratorio: terminal de solo lectura sobre el escenario simulado.

Cómo correrlo: `streamlit run app.py --server.address 127.0.0.1 --server.port 8501`
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import core
import explain
import incidents
import ingest
import mitigation
import models
import risk
import scenario
import soc_view
import theme
import topology
import wire_sim

st.set_page_config(page_title="Sistema DOS", layout="wide", initial_sidebar_state="expanded")
theme.inject()

VIEW_CENTER = "Centro de operaciones"
VIEW_EXEC = "Resumen ejecutivo"
VIEW_PACKETS = "Análisis de paquetes"
VIEW_LAB = "Laboratorio"
VIEW_SENSOR = "Sensor en vivo"


@contextmanager
def panel(title: str | None = None):
    """Panel plano con encabezado. Es la unidad de la cuadrícula de la pantalla."""
    with st.container(border=True):
        if title:
            st.markdown(theme.panel_title(title), unsafe_allow_html=True)
        yield


def tiles(items: list[tuple[str, str, str, str]]) -> None:
    """Fila de indicadores planos: (etiqueta, valor, detalle, color)."""
    cols = st.columns(len(items))
    for col, (label, value, sub, tone) in zip(cols, items):
        col.markdown(theme.tile(label, value, sub, tone), unsafe_allow_html=True)


def trend_figure(df: pd.DataFrame, color: str) -> go.Figure | None:
    if "timestamp" not in df.columns or not df["timestamp"].notna().any():
        return None
    ts = df.dropna(subset=["timestamp"]).copy()
    ts["minuto"] = pd.to_datetime(ts["timestamp"]).dt.floor("min")
    serie = ts.groupby("minuto")["packets_per_second"].mean().reset_index()
    fig = px.line(serie, x="minuto", y="packets_per_second")
    fig.update_traces(line_color=color)
    return theme.style_fig(fig, height=300, legend=False)


# ---------------------------------------------------------------------------
# Fuente de datos (solo para Centro de operaciones y Resumen ejecutivo)
# ---------------------------------------------------------------------------

def _source_key(name: str, n_rows: int, columns: tuple[str, ...]) -> tuple:
    return (name, n_rows, columns)


def _load_source() -> tuple[pd.DataFrame | None, str]:
    st.sidebar.header("Fuente de datos")
    choice = st.sidebar.radio(
        "Origen",
        ["Datos de demostración", "Archivo (CSV)", "Captura (PCAP/PCAPNG)"],
        label_visibility="collapsed",
    )

    if choice == "Datos de demostración":
        return core.demo_data(), "demostración"

    if choice == "Archivo (CSV)":
        uploaded = st.sidebar.file_uploader("Sube un CSV", type=["csv"])
        if uploaded is None:
            return None, "sin archivo"
        try:
            df = ingest.load_csv(uploaded.getvalue())
        except ingest.FileTooLargeError as exc:
            st.sidebar.error(str(exc))
            return None, "error"
        except Exception as exc:
            st.sidebar.error(f"No se pudo leer el archivo: {exc}")
            return None, "error"
        return df, uploaded.name

    uploaded = st.sidebar.file_uploader("Sube una captura", type=["pcap", "pcapng"])
    if uploaded is None:
        return None, "sin archivo"
    try:
        df, meta = ingest.pcap_to_flows(uploaded.getvalue())
    except Exception as exc:
        st.sidebar.error(f"No se pudo procesar la captura: {exc}")
        return None, "error"
    st.sidebar.caption(
        f"{meta['packets_processed']} paquetes procesados, {meta['flows']} flujos."
        + (" Captura truncada al tope de 200 000 paquetes." if meta["truncated"] else "")
    )
    return df, uploaded.name


# ---------------------------------------------------------------------------
# Análisis de paquetes (estilo Wireshark, simulado)
# ---------------------------------------------------------------------------

@st.cache_data(show_spinner=False)
def _capture_scenario():
    return scenario.generate_ticket_sale_scenario()


@st.cache_data(show_spinner=False)
def _lab_scenario():
    return scenario.apply_scenario_mitigation(scenario.generate_ticket_sale_scenario())


def render_packets() -> None:
    theme.appbar(VIEW_PACKETS, f"{scenario.SITE_NAME} (simulación)")
    st.info(
        "Sitio ficticio y tráfico sintético. Los paquetes no se envían a ninguna red: "
        "el detector calcula sus métricas con exactamente estos paquetes."
    )

    raw = _capture_scenario()
    minutes = [scenario.BASE_TIME + pd.Timedelta(minutes=i) for i in range(scenario.TOTAL_MINUTES)]
    ctrl = st.columns([1, 3])
    minute = ctrl[0].select_slider(
        "Minuto del escenario",
        options=minutes,
        value=minutes[25],
        format_func=lambda t: f"{t:%H:%M}",
    )
    expr = ctrl[1].text_input(
        "Filtro de visualización",
        value="",
        placeholder="Ejemplo: ip.src == 203.0.113.20 and tcp.flags.syn == 1",
    )

    packets = wire_sim.packets_from_minute(raw, pd.Timestamp(minute))
    shown, err = wire_sim.apply_filter(packets, expr)
    if err:
        st.error(err)

    main, side = st.columns([3, 1])
    with main:
        with panel("Lista de paquetes"):
            if shown.empty:
                st.caption("Ningún paquete coincide con el filtro en este minuto.")
                row = None
            else:
                event = st.dataframe(
                    shown.style.apply(wire_sim.row_css, axis=1).hide(axis="index"),
                    use_container_width=True,
                    hide_index=True,
                    height=300,
                    on_select="rerun",
                    selection_mode="single-row",
                    key="wire_list",
                )
                selected = getattr(getattr(event, "selection", None), "rows", []) or []
                pos = min(selected[0], len(shown) - 1) if selected else 0
                row = shown.iloc[pos]

        st.markdown(
            f'<div class="statusbar"><div>Minuto<b>{minute:%H:%M}</b></div>'
            f'<div>Paquetes en el minuto<b>{len(packets)}</b></div>'
            f'<div>Mostrados<b>{len(shown)}</b></div>'
            f'<div>Perfil<b>Predeterminado</b></div>'
            f'<div>Sitio<b>{scenario.SITE_NAME}</b></div></div>',
            unsafe_allow_html=True,
        )

        if row is not None:
            left, right = st.columns(2)
            with left:
                with panel("Detalle del paquete"):
                    st.code(wire_sim.packet_details(row, float(row["Peso"])), language="text")
            with right:
                with panel("Bytes del paquete (primeros 256)"):
                    st.code(wire_sim.hexdump(wire_sim.packet_bytes(row)[:256]), language="text")

    with side:
        flows = wire_sim.flows_from_packets(packets, pd.Timestamp(minute))
        with panel("Lo que calcula el detector"):
            if flows.empty:
                st.caption("Sin tráfico en este minuto.")
            else:
                res = risk.assess(flows)
                st.markdown(
                    theme.tile("Nivel de riesgo", res.level, f"{res.pct_outliers:.1f}% de orígenes atípicos", res.color),
                    unsafe_allow_html=True,
                )
                st.caption(res.recommendation)
                st.dataframe(flows.round(3), use_container_width=True, hide_index=True, height=300)
        st.download_button(
            "Exportar minuto (CSV)",
            data=packets.to_csv(index=False).encode("utf-8"),
            file_name=f"paquetes_{minute:%H%M}.csv",
            mime="text/csv",
        )


# ---------------------------------------------------------------------------
# Laboratorio (servidor simulado, solo lectura)
# ---------------------------------------------------------------------------

def render_sensor() -> None:
    import sensor_view

    theme.appbar(VIEW_SENSOR, "sensor de demostración")
    st.caption("Lee las alertas que escribe el sensor del contenedor en demo\\logs\\alertas.log.")
    if st.button("Actualizar"):
        st.rerun()

    status, alerts, exists = sensor_view.read_log()
    if not exists:
        st.info("Aún no hay registros del sensor. Levanta la demo con `docker compose up --build` desde la carpeta demo.")
        return

    last = alerts.iloc[-1] if not alerts.empty else None
    worst = "Ninguno" if alerts.empty else (
        "Crítico" if (alerts["Nivel"] == "Crítico").any() else "Elevado"
    )
    tones = {"Crítico": theme.CRIT, "Elevado": theme.WARN, "Ninguno": theme.OK}
    tiles([
        ("Alertas registradas", str(len(alerts)), "Ventanas con nivel Elevado o Crítico", theme.ACCENT),
        ("Nivel máximo", worst, "En toda la sesión del sensor", tones[worst]),
        ("Última alerta", last["Hora"] if last is not None else "n/d",
         f"Nivel {last['Nivel']}" if last is not None else "Sin alertas todavía", theme.ACCENT),
    ])
    st.write("")
    with panel("Alertas"):
        if alerts.empty:
            st.caption("El sensor no ha marcado ningún origen como atípico.")
        else:
            st.dataframe(alerts.iloc[::-1], use_container_width=True, hide_index=True, height=360)
    with panel("Estado del sensor"):
        st.code(status or "Sin línea de estado todavía.", language="text")


def render_lab() -> None:
    import lab_console
    import lab_linux
    import lab_terminal

    theme.appbar(VIEW_LAB, "servidor simulado")
    st.info(
        "Servidor simulado con datos sintéticos del escenario de venta de boletos. "
        "Los comandos solo leen registros; no se ejecuta nada en un equipo real."
    )
    mit = _lab_scenario()
    if "lab_console" not in st.session_state:
        st.session_state["lab_console"] = lab_console.LabConsole(mit.data, mit.threshold)
        st.session_state.update(lab_seq=0, lab_clear_seq=0, lab_output="", lab_seen=None)
    console = st.session_state["lab_console"]

    term_slot = st.container()

    with panel("Comandos de análisis"):
        st.caption(
            "Escribe el comando en la terminal, o pulsa Ejecutar en una tarjeta. "
            "Para cambiar el minuto del escenario usa `reloj HH:MM`, por ejemplo `reloj 20:25`."
        )
        queued: list[tuple[bool, str]] = []
        catalog = lab_linux.LINUX_CATALOG
        for row_start in range(0, len(catalog), 3):
            cols = st.columns(3, gap="small")
            for col, idx in zip(cols, range(row_start, min(row_start + 3, len(catalog)))):
                item = catalog[idx]
                with col, st.container(border=True):
                    st.markdown(f"**{item['titulo']}**")
                    st.code(item["cmd"], language="bash")
                    st.caption(item["que_hace"])
                    st.caption("Qué buscar: " + item["buscar"])
                    if st.button("Ejecutar", key=f"lab_run_{idx}", use_container_width=True):
                        queued.append((True, item["cmd"]))

    typed = st.session_state.get(lab_terminal.TERM_KEY)
    if isinstance(typed, dict) and typed.get("id") and typed["id"] != st.session_state["lab_seen"]:
        st.session_state["lab_seen"] = typed["id"]
        queued.append((False, typed["cmd"]))

    for echo, cmd in queued:
        out = console.execute(cmd)
        if out == "__CLEAR__":
            st.session_state["lab_clear_seq"] += 1
            st.session_state["lab_output"] = ""
        else:
            st.session_state["lab_output"] = (f"analista@sistema-dos-srv:~$ {cmd}\n{out}" if echo else out)
        st.session_state["lab_seq"] += 1

    with term_slot:
        lab_terminal.terminal(
            seq=st.session_state["lab_seq"],
            output=st.session_state["lab_output"] or "",
            clear_seq=st.session_state["lab_clear_seq"],
        )


# ---------------------------------------------------------------------------
# Resumen ejecutivo (gerencia)
# ---------------------------------------------------------------------------

def render_exec(df: pd.DataFrame, rr: risk.RiskResult, source: str) -> None:
    theme.appbar(VIEW_EXEC, source)
    n_sources = df["source_ip"].nunique() if "source_ip" in df.columns else None
    theme.statusbar([
        ("Registros analizados", f"{len(df):,}"),
        ("Orígenes distintos", str(n_sources) if n_sources is not None else "n/d"),
        ("Fuente", source),
    ])
    theme.riskstrip(
        rr.level, rr.color,
        f"{rr.pct_outliers:.1f}% del tráfico se aparta del comportamiento típico.",
        rr.recommendation,
    )
    tiles([
        ("Nivel de riesgo", rr.level, "Según el tráfico más reciente", rr.color),
        ("Tráfico normal", f"{100 - rr.pct_outliers:.1f}%", "Del total analizado", theme.OK),
        ("Orígenes distintos", str(n_sources) if n_sources is not None else "n/d", "Direcciones de red vistas", theme.ACCENT),
    ])

    st.write("")
    col_a, col_b = st.columns([2, 1])
    with col_a:
        with panel("Actividad reciente"):
            fig = trend_figure(df, rr.color)
            if fig is not None:
                fig.update_layout(xaxis_title="Hora", yaxis_title="Actividad relativa")
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.caption("Esta fuente no trae marcas de tiempo para graficar la tendencia.")
    with col_b:
        with panel("Orígenes bajo observación"):
            if rr.top_sources is not None and not rr.top_sources.empty:
                st.dataframe(rr.top_sources, use_container_width=True, hide_index=True)
            else:
                st.caption("No hay orígenes señalados en este periodo.")

    with panel("Reporte ejecutivo"):
        st.caption("Resumen de una página: nivel de riesgo, incidentes por severidad y los más relevantes.")
        summary = incidents.build_incident_log(df, is_outlier=rr.is_outlier)
        try:
            pdf_bytes = incidents.generate_pdf_report(summary, rr.level, rr.recommendation, source)
            st.download_button(
                "Descargar reporte ejecutivo (PDF)",
                pdf_bytes,
                file_name="reporte_ejecutivo_dos.pdf",
                mime="application/pdf",
            )
        except ImportError:
            st.warning("Falta instalar `reportlab` para generar el PDF (`pip install reportlab`).")

    st.caption(
        "Esta pantalla resume la señal para una decisión rápida. El detalle técnico está en "
        "Centro de operaciones y el análisis de paquetes está en su propio módulo."
    )


# ---------------------------------------------------------------------------
# Centro de operaciones (SOC)
# ---------------------------------------------------------------------------

def render_soc(df: pd.DataFrame, rr: risk.RiskResult, source: str) -> None:
    theme.appbar(VIEW_CENTER, source)
    n_labels = df["label"].nunique() if "label" in df.columns else None
    theme.statusbar([
        ("Filas", f"{len(df):,}"),
        ("Etiquetas distintas", str(n_labels) if n_labels is not None else "n/d"),
        ("Fuente", source),
    ])
    theme.riskstrip(
        rr.level, rr.color,
        f"{rr.pct_outliers:.1f}% del tráfico se aparta del comportamiento típico.",
        "Umbral estadístico; no sustituye el entrenamiento de un modelo. " + rr.recommendation,
    )

    tabs = st.tabs(["Panorama", "Distribución", "Modelos", "Mitigación", "Incidentes", "Servicio API", "Topología", "Datos"])

    # -- Panorama ---------------------------------------------------------
    with tabs[0]:
        items = [("Filas", f"{len(df):,}", "Registros de la fuente", theme.ACCENT)]
        if "label" in df.columns:
            no_normal = (df["label"].str.lower() != "normal").mean() * 100
            items.append(("Proporción no normal", f"{no_normal:.1f}%", "Según la etiqueta", theme.WARN))
        items.append(("Mediana PPS", f"{df['packets_per_second'].median():.1f}", "Paquetes por segundo", theme.ACCENT))
        tiles(items)

        st.write("")
        row1 = st.columns(2)
        with row1[0]:
            with panel("Orígenes de mayor riesgo"):
                if rr.top_sources is not None and not rr.top_sources.empty:
                    st.dataframe(rr.top_sources, use_container_width=True, hide_index=True)
                else:
                    st.caption("No hay orígenes señalados en este periodo.")
        with row1[1]:
            with panel("Paquetes por segundo"):
                fig = trend_figure(df, theme.ACCENT)
                if fig is not None:
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.caption("Esta fuente no trae marcas de tiempo.")

        if "label" in df.columns:
            row2 = st.columns(2)
            with row2[0]:
                with panel("Composición por etiqueta"):
                    counts = df["label"].value_counts().reset_index()
                    counts.columns = ["label", "conteo"]
                    fig = px.bar(counts, x="label", y="conteo")
                    st.plotly_chart(theme.style_fig(fig, height=300, legend=False), use_container_width=True)
            with row2[1]:
                with panel("PPS frente a bytes por segundo"):
                    fig = px.scatter(df, x="packets_per_second", y="bytes_per_second", color="label", opacity=0.7)
                    st.plotly_chart(theme.style_fig(fig, height=300), use_container_width=True)

    # -- Distribución -------------------------------------------------------
    with tabs[1]:
        row1 = st.columns(2)
        with row1[0]:
            with panel("Histograma de paquetes por segundo"):
                fig = px.histogram(df, x="packets_per_second", nbins=40)
                st.plotly_chart(theme.style_fig(fig, height=320, legend=False), use_container_width=True)
        with row1[1]:
            with panel("Correlación entre variables"):
                corr = df[core.FEATURES].corr()
                fig = px.imshow(corr, text_auto=".2f", color_continuous_scale="RdBu_r", zmin=-1, zmax=1)
                st.plotly_chart(theme.style_fig(fig, height=320, legend=False), use_container_width=True)

        row2 = st.columns(2)
        with row2[0]:
            with panel("Orígenes más activos"):
                if "source_ip" in df.columns:
                    top = (
                        df.groupby("source_ip")["packets_per_second"].sum()
                        .sort_values(ascending=False).head(12).reset_index()
                    )
                    fig = px.bar(top, x="source_ip", y="packets_per_second")
                    st.plotly_chart(theme.style_fig(fig, height=300, legend=False), use_container_width=True)
                else:
                    st.caption("Esta fuente no trae IP de origen.")
        with row2[1]:
            with panel("Métricas operativas"):
                op_cols = [c for c in ("cpu_pct", "ram_pct", "latency_ms", "packet_loss_pct") if c in df.columns]
                if op_cols:
                    melted = df[op_cols].melt(var_name="métrica", value_name="valor")
                    fig = px.box(melted, x="métrica", y="valor")
                    st.plotly_chart(theme.style_fig(fig, height=300, legend=False), use_container_width=True)
                else:
                    st.caption("La fuente actual no trae CPU, RAM, latencia ni pérdida; no se estiman.")

    # -- Modelos ------------------------------------------------------------
    with tabs[2]:
        mode = st.radio("Tipo de modelo", ["Supervisado (XGBoost)", "No supervisado (Isolation Forest)"], horizontal=True)

        if mode == "Supervisado (XGBoost)":
            if st.button("Entrenar clasificador"):
                try:
                    ingest.validate_supervised_labels(df)
                    with st.spinner("Entrenando XGBoost..."):
                        st.session_state["clf_result"] = models.fit_classifier(df)
                except (ingest.InsufficientLabelsError, ValueError) as exc:
                    st.error(str(exc))

            result = st.session_state.get("clf_result")
            if result:
                tiles([
                    ("Accuracy", f"{result['accuracy']:.3f}", "Aciertos totales", theme.ACCENT),
                    ("Precisión macro", f"{result['precision_macro']:.3f}", "Promedio por clase", theme.ACCENT),
                    ("Recall macro", f"{result['recall_macro']:.3f}", "Detección promedio por clase", theme.ACCENT),
                    ("F1 macro", f"{result['f1_macro']:.3f}", "Equilibrio precisión y recall", theme.ACCENT),
                ])
                st.caption(f"Entrenamiento: {result['n_train']} filas · Prueba: {result['n_test']} filas")

                row1 = st.columns(2)
                with row1[0]:
                    with panel("Matriz de confusión"):
                        cm_labels = result["confusion_matrix_labels"]
                        fig = px.imshow(
                            result["confusion_matrix"], x=cm_labels, y=cm_labels, text_auto=True,
                            labels=dict(x="Predicho", y="Real"),
                        )
                        st.plotly_chart(theme.style_fig(fig, height=340, legend=False), use_container_width=True)
                with row1[1]:
                    with panel("Importancia de variables"):
                        importance = pd.DataFrame(
                            sorted(result["feature_importance"].items(), key=lambda kv: kv[1]),
                            columns=["variable", "importancia"],
                        )
                        fig = px.bar(importance, x="importancia", y="variable", orientation="h")
                        st.plotly_chart(theme.style_fig(fig, height=340, legend=False), use_container_width=True)

                with panel("Explicabilidad por evento (SHAP)"):
                    if not explain.explain_available():
                        st.info("Falta instalar `shap` para esta sección (`pip install shap`). El resto del dashboard funciona sin él.")
                    else:
                        preds_df = result["predictions"]
                        wrong = preds_df[preds_df["y_true"] != preds_df["y_pred"]]
                        options = wrong.index.tolist() or preds_df.index.tolist()
                        chosen = st.selectbox(
                            "Fila de prueba a explicar (primero se muestran los errores del modelo)",
                            options,
                            format_func=lambda i: f"Fila {i} · real={preds_df.loc[i, 'y_true']} · predicho={preds_df.loc[i, 'y_pred']}",
                        )
                        if st.button("Explicar esta fila"):
                            try:
                                clf = result.get("_model")
                                if clf is None:
                                    st.warning("Vuelve a entrenar el clasificador para habilitar la explicación.")
                                else:
                                    exp = explain.explain_rows(clf, df, [chosen])
                                    fig = px.bar(exp[chosen], x="valor_shap", y="variable", orientation="h")
                                    st.plotly_chart(theme.style_fig(fig, height=300, legend=False), use_container_width=True)
                                    st.dataframe(exp[chosen], use_container_width=True, hide_index=True)
                            except Exception as exc:
                                st.error(f"No se pudo calcular la explicación: {exc}")

        else:
            contamination = st.slider("Contaminación esperada", 0.01, 0.25, 0.06, 0.01)
            if st.button("Ejecutar Isolation Forest"):
                try:
                    with st.spinner("Ejecutando Isolation Forest..."):
                        st.session_state["anomaly_result"] = models.fit_anomaly_detector(df, contamination=contamination)
                except ValueError as exc:
                    st.error(str(exc))

            result = st.session_state.get("anomaly_result")
            if result:
                tiles([("Filas marcadas como anómalas", f"{result['n_flagged']}", f"De {len(df)} filas", theme.WARN)])
                with panel("Mapa de anomalías"):
                    plot_df = df[core.FEATURES].copy()
                    plot_df["clasificación"] = result["classification"]
                    plot_df["score"] = result["scores"]
                    fig = px.scatter(
                        plot_df, x="packets_per_second", y="bytes_per_second",
                        color="clasificación", hover_data=["score"], opacity=0.7,
                    )
                    st.plotly_chart(theme.style_fig(fig, height=340), use_container_width=True)
                    st.caption("La contaminación es un umbral configurado, no una medida real de cuántos ataques hay. Revisa los casos marcados antes de actuar sobre ellos.")
                    st.download_button(
                        "Descargar resultado (CSV)",
                        plot_df.to_csv(index=False).encode("utf-8"),
                        file_name="anomalias.csv",
                        mime="text/csv",
                    )

    # -- Mitigación ---------------------------------------------------------
    with tabs[3]:
        st.caption(
            "Simula qué pasaría si se bloqueara todo origen que supere un umbral de paquetes por segundo. "
            "No bloquea nada: calcula, contra estos mismos datos, cuánto tráfico quedaría del otro lado del umbral."
        )
        if st.button("Calcular curva de umbrales"):
            st.session_state["mitigation_result"] = mitigation.simulate_threshold_curve(df)

        mres = st.session_state.get("mitigation_result")
        if mres:
            row1 = st.columns(2)
            with row1[0]:
                with panel("Bloqueado frente a umbral"):
                    fig = go.Figure()
                    fig.add_trace(go.Scatter(x=mres.curve["threshold"], y=mres.curve["pct_blocked"], name="% del tráfico bloqueado"))
                    if mres.has_labels:
                        fig.add_trace(go.Scatter(x=mres.curve["threshold"], y=mres.curve["pct_attack_blocked"], name="% del ataque bloqueado"))
                        fig.add_trace(go.Scatter(x=mres.curve["threshold"], y=mres.curve["pct_legit_blocked"], name="% de legítimo afectado"))
                    fig.add_vline(x=mres.recommended_threshold, line_dash="dash", line_color=theme.OK)
                    fig.update_layout(xaxis_title="Umbral (paquetes/s)", yaxis_title="%")
                    st.plotly_chart(theme.style_fig(fig, height=340), use_container_width=True)
            with row1[1]:
                with panel("Umbral sugerido"):
                    tiles([(
                        "Umbral", f"{mres.recommended_threshold:.0f} pps",
                        "Equilibra bloquear ataque y afectar legítimo" if mres.has_labels else "Bloquea cerca de 5% del tráfico (sin etiquetas)",
                        theme.ACCENT,
                    )])
                    chosen_threshold = st.slider(
                        "Ajuste manual del umbral",
                        float(mres.curve["threshold"].min()),
                        float(mres.curve["threshold"].max()),
                        float(mres.recommended_threshold),
                    )
                    applied = mitigation.apply_threshold(df, chosen_threshold)
                    n_blocked = int(applied["bloqueado"].sum())
                    st.metric("Flujos que se bloquearían", f"{n_blocked} de {len(df)}")
                    if mres.has_labels:
                        legit_blocked = int((applied["bloqueado"] & (applied["label"].str.lower() == "normal")).sum())
                        st.caption(f"De esos, {legit_blocked} eran tráfico etiquetado como normal (falso positivo de la política).")

            with panel("Flujos que se bloquearían"):
                st.dataframe(applied[applied["bloqueado"]].head(50), use_container_width=True, hide_index=True)
                st.download_button(
                    "Descargar lista completa (CSV)",
                    applied[applied["bloqueado"]].to_csv(index=False).encode("utf-8"),
                    file_name="flujos_a_bloquear.csv",
                    mime="text/csv",
                )
        else:
            st.info("Presiona \"Calcular curva de umbrales\" para empezar.")

    # -- Incidentes -----------------------------------------------------------
    with tabs[4]:
        st.caption(
            "Combina el umbral estadístico con Isolation Forest y el clasificador "
            "(cuando ya se corrieron en Modelos) en una sola bitácora con severidad."
        )
        anomaly_result = st.session_state.get("anomaly_result")
        clf_result = st.session_state.get("clf_result")
        anomaly_classification = pd.Series(anomaly_result["classification"], index=df.index) if anomaly_result else None
        predictions_series = clf_result["predictions"]["y_pred"] if clf_result is not None else None

        summary = incidents.build_incident_log(
            df, is_outlier=rr.is_outlier, anomaly_classification=anomaly_classification, predictions=predictions_series
        )

        row1 = st.columns([1, 2])
        with row1[0]:
            with panel("Incidentes por severidad"):
                counts = summary.counts_by_severity.reset_index(name="conteo").rename(columns={"index": "severidad"})
                fig = px.bar(counts, x="severidad", y="conteo", color="severidad", color_discrete_map=theme.SEVERITY_COLORS)
                st.plotly_chart(theme.style_fig(fig, height=300, legend=False), use_container_width=True)
        with row1[1]:
            with panel(f"Bitácora · {len(summary.table)} incidentes"):
                st.dataframe(summary.table.head(100), use_container_width=True, hide_index=True)

        with panel("Reporte ejecutivo"):
            try:
                pdf_bytes = incidents.generate_pdf_report(summary, rr.level, rr.recommendation, source)
                st.download_button(
                    "Descargar reporte ejecutivo (PDF)",
                    pdf_bytes,
                    file_name="reporte_ejecutivo_dos.pdf",
                    mime="application/pdf",
                )
            except ImportError:
                st.warning("Falta instalar `reportlab` para generar el PDF (`pip install reportlab`).")

    # -- Servicio API -----------------------------------------------------------
    with tabs[5]:
        st.caption(
            "Corre el servicio de demostración por separado (`uvicorn dosguard.service:app --host 127.0.0.1 --port 8000`) "
            "y súbelo aquí; Streamlit no lo inicia ni lo consulta automáticamente."
        )
        events_file = st.file_uploader("data/http_events.csv", type=["csv"], key="http_events")
        events_df = None
        if events_file is not None:
            events_df = pd.read_csv(events_file)
        else:
            default_path = Path(__file__).resolve().parent / "data" / "http_events.csv"
            if default_path.exists():
                events_df = pd.read_csv(default_path)
                st.caption(f"Usando {default_path}")

        if events_df is not None and not events_df.empty:
            total = len(events_df)
            rejected = (events_df["status"] == 429).sum()
            p95 = events_df["latency_ms"].quantile(0.95)
            tiles([
                ("Solicitudes", f"{total:,}", "Eventos recibidos", theme.ACCENT),
                ("HTTP 429", f"{rejected}", f"{rejected / total * 100:.1f}% rechazadas por límite", theme.WARN),
                ("Latencia p95", f"{p95:.1f} ms", "95% de las respuestas tardan menos", theme.ACCENT),
            ])

            events_df["timestamp_utc"] = pd.to_datetime(events_df["timestamp_utc"], errors="coerce")
            per_min = events_df.set_index("timestamp_utc").resample("1min").size().reset_index(name="solicitudes")
            row1 = st.columns(2)
            with row1[0]:
                with panel("Solicitudes por minuto"):
                    fig = px.line(per_min, x="timestamp_utc", y="solicitudes")
                    st.plotly_chart(theme.style_fig(fig, height=300, legend=False), use_container_width=True)
            with row1[1]:
                with panel("Códigos de respuesta"):
                    by_status = events_df["status"].value_counts().reset_index()
                    by_status.columns = ["status", "conteo"]
                    fig = px.bar(by_status, x="status", y="conteo")
                    st.plotly_chart(theme.style_fig(fig, height=300, legend=False), use_container_width=True)
            with panel("Histograma de latencia"):
                fig = px.histogram(events_df, x="latency_ms", nbins=40)
                st.plotly_chart(theme.style_fig(fig, height=260, legend=False), use_container_width=True)
        else:
            st.info("Todavía no hay eventos del API que mostrar.")

    # -- Topología ------------------------------------------------------------
    with tabs[6]:
        cur = st.session_state.get("topo_mode", "externa")
        col_a, col_b = st.columns(2)
        out_clicked = col_a.button("Vista externa", use_container_width=True, type="primary" if cur == "externa" else "secondary", key="btn_externa")
        in_clicked = col_b.button("Vista interna", use_container_width=True, type="primary" if cur == "interna" else "secondary", key="btn_interna")
        if out_clicked:
            cur = "externa"
        if in_clicked:
            cur = "interna"
        st.session_state["topo_mode"] = cur
        mode = cur

        sim_df = scenario.generate_ticket_sale_scenario()
        mit = scenario.apply_scenario_mitigation(sim_df)
        timeline = scenario.build_timeline(mit.data)
        first_alert = scenario.detect_escalation(mit.data)
        confirmed = scenario.detect_confirmed_attack(mit.data)
        mitigation_start = timeline.loc[timeline["phase"] == "Mitigación activa", "timestamp"].min()

        minutes = timeline["timestamp"].tolist()
        idx = st.select_slider(
            "Minuto de la simulación",
            options=list(range(len(minutes))),
            value=15,
            format_func=lambda i: minutes[i].strftime("%H:%M"),
        )
        current_time = minutes[idx]
        row = timeline.iloc[idx]
        phase = str(row["phase"])

        attacking = phase in ("Ataque DoS", "Mitigación activa")
        is_mitigating = pd.notna(mitigation_start) and current_time >= mitigation_start
        is_confirmed = confirmed is not None and current_time >= confirmed
        is_alerted = first_alert is not None and current_time >= first_alert

        status: dict[str, str] = {}
        if attacking:
            status["bots"] = "atacando"
            status["cdn"] = "bloqueando" if is_mitigating else "bajo_carga"
            status["balanceador"] = "bloqueando" if is_mitigating else "bajo_carga"
            status["servidores"] = "normal" if is_mitigating else "bajo_carga"
            status["span"] = "detectando"
        if is_mitigating:
            status["sistema"] = "bloqueando"
            status["soc"] = "alerta"
        elif is_confirmed:
            status["sistema"] = "detectando"
            status["soc"] = "alerta"
        elif is_alerted:
            status["sistema"] = "alerta"

        if mode == "externa":
            notes = {
                "bots": f"{int(row['n_atacantes'])} orígenes activos" if attacking else "Sin actividad",
                "usuarios": "Compran boletos",
                "cdn": f"{row['carga_bruta']:,.0f} pps entrando",
                "servidores": f"{row['carga_efectiva']:,.0f} pps atendidos",
            }
        else:
            notes = {
                "cdn": "Entrada filtrada" if is_mitigating else "Entrada sin filtrar",
                "balanceador": f"{row['carga_efectiva']:,.0f} pps",
                "servidores": f"{row['carga_efectiva']:,.0f} pps atendidos",
                "bd": "Sin acceso directo",
                "span": "Copia del tráfico",
                "sistema": "Mitigación activa" if is_mitigating else ("Ataque confirmado" if is_confirmed else ("Alerta temprana" if is_alerted else "En análisis")),
                "soc": "Recibe alerta" if (is_confirmed or is_mitigating) else "Sin alertas",
            }

        row1 = st.columns([5, 2])
        with row1[0]:
            with panel(f"{'Vista externa' if mode == 'externa' else 'Vista interna'} · fase: {phase}"):
                st.markdown(
                    topology.scene_svg(mode, status=status, notes=notes, show_attack=attacking, show_mitigation=is_mitigating),
                    unsafe_allow_html=True,
                )
        with row1[1]:
            with panel("Estado en este minuto"):
                tiles([("Hora simulada", current_time.strftime("%H:%M"), f"Fase: {phase}", theme.ACCENT)])
                st.write("")
                tiles([("Carga en el servidor", f"{row['carga_efectiva']:,.0f} pps", f"De {row['carga_bruta']:,.0f} pps generados", theme.WARN if attacking else theme.OK)])
                st.write("")
                if is_mitigating:
                    st.success(f"Mitigación activa · umbral: {mit.threshold:,.0f} pps")
                elif is_confirmed:
                    st.warning("Ataque confirmado · mitigación aún no desplegada")
                elif is_alerted:
                    st.info("Alerta temprana (puede ser un pico legítimo)")
                else:
                    st.caption("Sin alertas activas.")

        if mode == "interna":
            info = topology.DEFENDER_VIEW[phase]
            row_def = st.columns(2)
            with row_def[0]:
                with panel("Qué observa el defensor en esta fase"):
                    st.markdown(f"**Señal:** {info['observa']}")
                    st.markdown(f"**Herramientas de monitoreo:** {info['herramientas']}")
            with row_def[1]:
                with panel("Cómo lo identifica un analista (defensivo)"):
                    for i, step in enumerate(topology.ANALYST_STEPS, 1):
                        st.markdown(f"{i}. {step}")

            st.warning(
                "Datos simulados: estas cifras salen de la simulación sintética (scenario.py), no de una red real. "
                "Tienen la misma estructura que daría un SPAN y los logs de SRV-WEB."
            )
            soc_minute = current_time
            tbl_ind = soc_view.indicators(mit.data, soc_minute, mit.threshold, is_mitigating)
            tbl_src = soc_view.top_sources(mit.data, soc_minute)
            row_soc = st.columns([3, 2])
            with row_soc[0]:
                with panel("Indicadores del SOC (ventana de 3 minutos)"):
                    st.dataframe(tbl_ind, use_container_width=True, hide_index=True, height=260)
            with row_soc[1]:
                with panel("Borde de la red en este minuto"):
                    tiles([(
                        "Flujos bloqueados",
                        f"{soc_view.blocked_share(mit.data, soc_minute, mit.threshold, is_mitigating):.0%}",
                        "Del minuto actual, por encima del umbral",
                        theme.CRIT,
                    )])
            with panel("Orígenes más activos (clasificados por comportamiento, no por etiqueta)"):
                st.dataframe(tbl_src, use_container_width=True, hide_index=True, height=320)
            with panel("Registro de flujos del minuto (formato de captura del SPAN)"):
                st.code(soc_view.flow_log(mit.data, soc_minute, mit.threshold, is_mitigating), language="text")
        else:
            with panel("Qué ve alguien desde afuera"):
                st.markdown(
                    "Desde afuera el sitio solo se nota lento o caído. No se ve de dónde viene el tráfico "
                    "ni cuántos orígenes participan. Cambia a **Vista interna** para ver lo que observa el equipo de seguridad."
                )

        with panel("Línea de tiempo completa"):
            fig_tl = go.Figure()
            fig_tl.add_trace(go.Scatter(x=timeline["timestamp"], y=timeline["carga_bruta"], name="Carga bruta", line=dict(color=theme.CRIT, width=2.5)))
            fig_tl.add_trace(go.Scatter(x=timeline["timestamp"], y=timeline["carga_efectiva"], name="Carga efectiva", line=dict(color=theme.OK, width=2.5)))
            fig_tl.add_vline(x=current_time, line_dash="dot", line_color=theme.MUTED)
            if confirmed is not None:
                fig_tl.add_vline(x=confirmed, line_dash="dash", line_color=theme.WARN, annotation_text="Ataque confirmado")
            if pd.notna(mitigation_start):
                fig_tl.add_vline(x=mitigation_start, line_dash="dash", line_color=theme.OK, annotation_text="Mitigación")
            fig_tl.update_layout(xaxis_title="Hora", yaxis_title="Paquetes/s")
            st.plotly_chart(theme.style_fig(fig_tl, height=340), use_container_width=True)

    # -- Datos ----------------------------------------------------------------
    with tabs[7]:
        missing = df[core.FEATURES].isna().sum()
        summary_json = {
            "fuente": source,
            "filas": len(df),
            "features": core.FEATURES,
            "faltantes_por_feature": {k: int(v) for k, v in missing.items()},
        }
        row1 = st.columns(2)
        with row1[0]:
            with panel("Resumen del conjunto"):
                st.json(summary_json)
        with row1[1]:
            with panel("Vista previa (100 filas)"):
                st.dataframe(df.head(100), use_container_width=True)

        st.download_button(
            "Descargar CSV normalizado",
            df.to_csv(index=False).encode("utf-8"),
            file_name="datos_normalizados.csv",
            mime="text/csv",
        )


# ---------------------------------------------------------------------------
# Navegación y arranque
# ---------------------------------------------------------------------------

st.sidebar.header("Módulos")
view = st.sidebar.radio(
    "Módulo",
    [VIEW_CENTER, VIEW_EXEC, VIEW_PACKETS, VIEW_SENSOR, VIEW_LAB],
    label_visibility="collapsed",
)

if view == VIEW_PACKETS:
    render_packets()
    st.stop()

if view == VIEW_LAB:
    render_lab()
    st.stop()

if view == VIEW_SENSOR:
    render_sensor()
    st.stop()

data, source_name = _load_source()

if data is None:
    theme.appbar(view, "sin fuente")
    st.info("Elige una fuente de datos en la barra lateral para empezar.")
    st.stop()

key = _source_key(source_name, len(data), tuple(data.columns))
if st.session_state.get("source_key") != key:
    st.session_state["source_key"] = key
    st.session_state.pop("clf_result", None)
    st.session_state.pop("anomaly_result", None)
    st.session_state.pop("mitigation_result", None)

risk_result = risk.assess(data)

if view == VIEW_EXEC:
    render_exec(data, risk_result, source_name)
else:
    render_soc(data, risk_result, source_name)

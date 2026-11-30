"""
incidents.py
============
Convierte los resultados ya calculados (semáforo de riesgo, Isolation
Forest, clasificador) en una bitácora de incidentes con severidad, y
arma un reporte ejecutivo en PDF a partir de esa bitácora.

No decide nada por sí mismo: toma lo que otros módulos ya calcularon y lo
organiza para que una persona (SOC o gerencia) se lleve algo accionable,
no solo gráficas.
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from datetime import datetime, timezone

import pandas as pd

import core

SEVERITY_ORDER = ["Baja", "Media", "Alta", "Crítica"]


@dataclass
class IncidentSummary:
    table: pd.DataFrame
    counts_by_severity: pd.Series
    total: int


def _severity_from_score(is_outlier: bool, is_flagged_anomaly: bool, predicted_attack: bool) -> str:
    """Combina tres señales independientes (heurística robusta, Isolation
    Forest, clasificador supervisado) en una severidad: entre más señales
    coinciden en marcar una fila, más alta la severidad. Esto evita que
    un solo modelo ruidoso dispare una alerta crítica por sí solo."""
    votes = sum([bool(is_outlier), bool(is_flagged_anomaly), bool(predicted_attack)])
    if votes == 0:
        return "Baja"
    if votes == 1:
        return "Media"
    if votes == 2:
        return "Alta"
    return "Crítica"


def build_incident_log(
    df: pd.DataFrame,
    is_outlier: pd.Series | None = None,
    anomaly_classification: pd.Series | None = None,
    predictions: pd.Series | None = None,
) -> IncidentSummary:
    """Arma la bitácora. Cada argumento es opcional: la función funciona
    con solo la heurística de riesgo (siempre disponible) y se enriquece
    si ya se corrieron Isolation Forest y/o el clasificador en esta
    sesión. Solo entran a la bitácora las filas con al menos una señal
    positiva -- no se listan las 480 filas "normales" de la demo."""
    n = len(df)
    outlier_flags = is_outlier if is_outlier is not None else pd.Series(False, index=df.index)
    anomaly_flags = (
        (anomaly_classification == "Anómalo") if anomaly_classification is not None else pd.Series(False, index=df.index)
    )
    if predictions is not None:
        # El clasificador solo opina sobre su partición de prueba (25% de
        # las filas): reindexamos a todo el DataFrame y las filas sin
        # predicción (no evaluadas) cuentan como "sin señal", no como
        # "ataque" ni "normal".
        attack_flags = (
            predictions.astype(str).str.lower().ne("normal").reindex(df.index, fill_value=False)
        )
    else:
        attack_flags = pd.Series(False, index=df.index)

    any_signal = outlier_flags | anomaly_flags | attack_flags
    if not any_signal.any():
        empty = pd.DataFrame(
            columns=["timestamp", "source_ip", "packets_per_second", "bytes_per_second", "severidad", "señales"]
        )
        return IncidentSummary(table=empty, counts_by_severity=pd.Series(dtype=int), total=n)

    rows = df.loc[any_signal].copy()
    rows["severidad"] = [
        _severity_from_score(o, a, p)
        for o, a, p in zip(outlier_flags[any_signal], anomaly_flags[any_signal], attack_flags[any_signal])
    ]
    signal_labels = []
    for o, a, p in zip(outlier_flags[any_signal], anomaly_flags[any_signal], attack_flags[any_signal]):
        labels = []
        if o:
            labels.append("umbral estadístico")
        if a:
            labels.append("Isolation Forest")
        if p:
            labels.append("clasificador")
        signal_labels.append(", ".join(labels))
    rows["señales"] = signal_labels

    display_cols = [c for c in ("timestamp", "source_ip", "packets_per_second", "bytes_per_second", "severidad", "señales") if c in rows.columns or c in ("severidad", "señales")]
    rows = rows[display_cols]
    rows["severidad"] = pd.Categorical(rows["severidad"], categories=SEVERITY_ORDER, ordered=True)
    rows = rows.sort_values("severidad", ascending=False)

    counts = rows["severidad"].value_counts().reindex(SEVERITY_ORDER, fill_value=0)
    return IncidentSummary(table=rows, counts_by_severity=counts, total=n)


def generate_pdf_report(summary: IncidentSummary, risk_level: str, risk_recommendation: str, source_name: str) -> bytes:
    """Reporte ejecutivo de una página: nivel de riesgo, conteo de
    incidentes por severidad y los 15 de mayor severidad. Usa reportlab;
    si no está instalado, levanta ImportError con un mensaje claro (el
    dashboard lo atrapa y lo muestra como aviso, no como error crudo)."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, topMargin=0.6 * inch, bottomMargin=0.6 * inch)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("Reporte ejecutivo — Detección de DoS", styles["Title"]))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(Paragraph(f"Generado: {now} · Fuente: {source_name}", styles["Normal"]))
    story.append(Spacer(1, 16))

    story.append(Paragraph(f"<b>Nivel de riesgo actual:</b> {risk_level}", styles["Heading2"]))
    story.append(Paragraph(risk_recommendation, styles["Normal"]))
    story.append(Spacer(1, 16))

    story.append(Paragraph("Incidentes por severidad", styles["Heading2"]))
    sev_data = [["Severidad", "Conteo"]] + [[k, str(v)] for k, v in summary.counts_by_severity.items()]
    sev_table = Table(sev_data, colWidths=[2.5 * inch, 1.5 * inch])
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(sev_table)
    story.append(Spacer(1, 16))

    story.append(Paragraph(f"Top 15 incidentes de mayor severidad (de {len(summary.table)} detectados)", styles["Heading2"]))
    if summary.table.empty:
        story.append(Paragraph("No se detectaron incidentes en este periodo.", styles["Normal"]))
    else:
        top = summary.table.head(15)
        cols = list(top.columns)
        data = [cols] + top.astype(str).values.tolist()
        inc_table = Table(data, repeatRows=1)
        inc_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ]
            )
        )
        story.append(inc_table)

    story.append(Spacer(1, 20))
    story.append(
        Paragraph(
            "Generado automáticamente por el prototipo de detección de DoS. "
            "Las severidades combinan un umbral estadístico, Isolation Forest y un clasificador "
            "supervisado cuando están disponibles; revisar antes de tomar acción sobre la red real.",
            styles["Italic"],
        )
    )

    doc.build(story)
    return buf.getvalue()

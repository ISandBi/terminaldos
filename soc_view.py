"""
soc_view.py
===========
Datos para el panel del SOC en la vista interna. Todo se calcula a partir
de los registros de la simulación (scenario.py) y de la política de
mitigación aplicada; nada está escrito a mano.

Importante: la simulación es sintética. Estas cifras son consistentes entre
sí y tienen la misma estructura que daría una captura del SPAN y los logs de
SRV-WEB, pero no provienen de tráfico real. La app lo dice en pantalla.

Lo que el analista NO ve directamente: la columna 'label' de la simulación
(qué origen es bot y cuál es comprador). El panel clasifica cada origen solo
por su comportamiento observable (proporción de SYN sin ACK, volumen).
"""

from __future__ import annotations

import pandas as pd

SERVICE_IP = "192.168.10.10"
SERVICE_PORT = 443
WINDOW_MINUTES = 3

# Umbrales de referencia que el SOC usaría para marcar un indicador.
THRESHOLDS = {
    "syn_ratio": 0.5,       # proporción media de SYN por flujo
    "syn_sin_ack": 0.5,     # fracción de flujos con SYN alto y ACK casi nulo
    "top_source_share": 0.2,  # participación del origen más activo en el volumen
    "pps_total": 2000.0,    # paquetes/s agregados que ya son anómalos
}


def _window(sim_df: pd.DataFrame, minute: pd.Timestamp) -> pd.DataFrame:
    start = minute - pd.Timedelta(minutes=WINDOW_MINUTES - 1)
    return sim_df[(sim_df["timestamp"] >= start) & (sim_df["timestamp"] <= minute)]


def _minute_rows(sim_df: pd.DataFrame, minute: pd.Timestamp) -> pd.DataFrame:
    return sim_df[sim_df["timestamp"].dt.floor("min") == minute]


def classify_source(flows: pd.DataFrame) -> str:
    """Clasificación observable por comportamiento, sin usar la etiqueta."""
    syn = flows["syn_ratio"].mean()
    ack = flows["ack_ratio"].mean()
    if syn >= 0.5 and ack < 0.15:
        return "SYN sin completar"
    if ack >= 0.3:
        return "Sesión completa"
    return "Mixto"


def indicators(sim_df: pd.DataFrame, minute: pd.Timestamp, threshold: float, mitigating: bool) -> pd.DataFrame:
    """Tabla de indicadores del SOC para el minuto dado, con valor, umbral y estado."""
    win = _window(sim_df, minute)
    if win.empty:
        return pd.DataFrame(columns=["indicador", "valor", "umbral", "estado"])

    pps_total = float(win.groupby(win["timestamp"].dt.floor("min"))["packets_per_second"].sum().mean())
    syn_mean = float(win["syn_ratio"].mean())
    sin_ack_share = float(((win["syn_ratio"] >= 0.5) & (win["ack_ratio"] < 0.15)).mean())

    per_source = win.groupby("source_ip")["packets_per_second"].sum().sort_values(ascending=False)
    top_share = float(per_source.iloc[0] / per_source.sum()) if per_source.sum() else 0.0
    n_sources = int(win["source_ip"].nunique())

    rows = [
        ("Paquetes/s agregados (media de la ventana)", f"{pps_total:,.0f}", f"> {THRESHOLDS['pps_total']:,.0f}",
         pps_total > THRESHOLDS["pps_total"]),
        ("SYN por flujo (media)", f"{syn_mean:.2f}", f"> {THRESHOLDS['syn_ratio']:.2f}",
         syn_mean > THRESHOLDS["syn_ratio"]),
        ("Flujos SYN sin ACK (fracción)", f"{sin_ack_share:.0%}", f"> {THRESHOLDS['syn_sin_ack']:.0%}",
         sin_ack_share > THRESHOLDS["syn_sin_ack"]),
        ("Participación del origen más activo", f"{top_share:.0%}", f"> {THRESHOLDS['top_source_share']:.0%}",
         top_share > THRESHOLDS["top_source_share"]),
        ("Orígenes distintos en la ventana", f"{n_sources}", "referencia", False),
    ]
    out = pd.DataFrame(rows, columns=["indicador", "valor", "umbral", "anómalo"])
    out["estado"] = out["anómalo"].map({True: "Anómalo", False: "Normal"})
    if mitigating:
        out.loc[len(out)] = [
            "Política de umbral activa", f"{threshold:,.0f} pps por flujo", "referencia", False, "Activa"
        ]
    return out.drop(columns="anómalo")


def top_sources(sim_df: pd.DataFrame, minute: pd.Timestamp, n: int = 8) -> pd.DataFrame:
    """Orígenes con más volumen en la ventana, clasificados por comportamiento."""
    win = _window(sim_df, minute)
    if win.empty:
        return pd.DataFrame(columns=["origen", "flujos", "pps", "participación", "comportamiento"])
    total = win["packets_per_second"].sum()
    rows = []
    for src, flows in win.groupby("source_ip"):
        pps = float(flows["packets_per_second"].sum())
        rows.append(
            {
                "origen": src,
                "flujos": int(len(flows)),
                "pps": round(pps),
                "participación": f"{pps / total:.1%}" if total else "0%",
                "comportamiento": classify_source(flows),
            }
        )
    table = pd.DataFrame(rows).sort_values("pps", ascending=False).head(n)
    return table.reset_index(drop=True)


def flow_log(
    sim_df: pd.DataFrame,
    minute: pd.Timestamp,
    threshold: float,
    mitigating: bool,
    n: int = 14,
) -> str:
    """Líneas tipo captura de flujos del minuto, con la misma estructura que
    una salida de análisis del SPAN. Muestra primero los flujos más intensos."""
    rows = _minute_rows(sim_df, minute).sort_values("packets_per_second", ascending=False).head(n)
    lines = []
    for _, r in rows.iterrows():
        proto = "TCP" if r["tcp_ratio"] >= 0.5 else "UDP"
        if mitigating and r["packets_per_second"] > threshold:
            action = "DROP  (rate-limit R-EDGE)"
        else:
            action = "ALLOW"
        lines.append(
            f"{r['timestamp']:%H:%M:%S}  {r['source_ip']:<15} -> {SERVICE_IP}:{SERVICE_PORT:<5} "
            f"{proto}  pps={r['packets_per_second']:>7,.0f}  "
            f"SYN={r['syn_ratio']:.2f} ACK={r['ack_ratio']:.2f}  {action}"
        )
    if not lines:
        return "Sin flujos registrados en este minuto."
    return "\n".join(lines)


def blocked_share(sim_df: pd.DataFrame, minute: pd.Timestamp, threshold: float, mitigating: bool) -> float:
    if not mitigating:
        return 0.0
    rows = _minute_rows(sim_df, minute)
    if rows.empty:
        return 0.0
    return float((rows["packets_per_second"] > threshold).mean())

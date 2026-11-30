"""
scenario.py
===========
Escenario narrativo: la apertura de venta de boletos de un concierto en
un sitio de venta ficticio ("TicketFlow Demo" -- no es ninguna marca
real), que a los pocos minutos recibe un ataque DoS desde una red de
orígenes sintéticos, y cómo el propio sistema (risk.py + mitigation.py)
detectaría y empezaría a mitigar ese tráfico.

Cinco fases, en una sola línea de tiempo de 60 minutos:

1. Preventa       -- tráfico bajo, normal.
2. Apertura       -- la venta abre: tráfico legítimo sube de golpe.
3. Ataque DoS     -- una red de orígenes sintéticos satura el sitio
                     (SYN flood + HTTP flood) encima del tráfico legítimo.
4. Mitigación     -- el mismo ataque continúa, pero ya con la política de
                     umbral (mitigation.py) aplicada: la mayoría de ese
                     tráfico se descarta antes de llegar al servidor.
5. Recuperación   -- el ataque cede, el tráfico vuelve a niveles normales.

No genera ni envía tráfico real -- es un dataset sintético con la misma
forma que produce core.demo_data(), pensado para mostrar el flujo
completo detección → mitigación sobre una historia concreta.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

import mitigation
import risk

PHASES = ["Preventa", "Apertura de venta", "Ataque DoS", "Mitigación activa", "Recuperación"]
MITIGATION_PHASES = {"Mitigación activa", "Recuperación"}

BASE_TIME = pd.Timestamp("2026-11-27 20:00:00")
TOTAL_MINUTES = 60

# (inicio_min, fin_min, fase, filas_legit/min, rango_pps_legit, filas_ataque/min, rango_pps_ataque)
PHASE_SPECS = [
    (0, 10, "Preventa", 6, (15, 45), 0, None),
    (10, 15, "Apertura de venta", 18, (150, 500), 0, None),
    (15, 35, "Ataque DoS", 18, (150, 500), 15, (1800, 5200)),
    (35, 50, "Mitigación activa", 14, (120, 420), 15, (1800, 5200)),
    (50, 60, "Recuperación", 10, (60, 160), 0, None),
]

# Rangos reservados para documentación (RFC 5737 / RFC 5398): nunca se
# resuelven ni se usan para conectar a nada real, solo para que la
# demostración tenga direcciones de origen con las que trabajar.
LEGIT_POOL = [f"198.51.100.{i}" for i in range(2, 60)]
ATTACKER_POOL = [f"203.0.113.{i}" for i in range(2, 50)]

SITE_NAME = "TicketFlow Demo"


def _legit_row(rng: np.random.Generator, ts: pd.Timestamp, pps: float, phase: str) -> dict:
    bps = pps * rng.uniform(600, 1400)
    return {
        "timestamp": ts,
        "source_ip": rng.choice(LEGIT_POOL),
        "phase": phase,
        "label": "Normal",
        "packets_per_second": pps,
        "bytes_per_second": bps,
        "syn_ratio": float(np.clip(rng.normal(0.05, 0.02), 0, 1)),
        "ack_ratio": float(np.clip(rng.normal(0.45, 0.06), 0, 1)),
        "unique_ports": float(rng.integers(1, 6)),
        "active_connections": float(max(1, pps / 8)),
        "mean_packet_size": bps / pps if pps else 0.0,
        "tcp_ratio": 0.9,
        "udp_ratio": 0.1,
    }


def _attack_row(rng: np.random.Generator, ts: pd.Timestamp, pps: float, phase: str) -> dict:
    kind = rng.choice(["SYN flood", "HTTP flood"], p=[0.6, 0.4])
    bps = pps * (rng.uniform(60, 160) if kind == "SYN flood" else rng.uniform(500, 900))
    syn_ratio = float(np.clip(rng.normal(0.9, 0.04), 0, 1)) if kind == "SYN flood" else float(np.clip(rng.normal(0.15, 0.05), 0, 1))
    ack_ratio = float(np.clip(rng.normal(0.02, 0.01), 0, 1)) if kind == "SYN flood" else float(np.clip(rng.normal(0.4, 0.05), 0, 1))
    return {
        "timestamp": ts,
        # Un conjunto pequeño y repetido de orígenes, para que las tablas
        # de "top offenders" tengan sentido (una red de bots concentrada,
        # no una IP distinta por fila).
        "source_ip": rng.choice(ATTACKER_POOL[: 20 if kind == "SYN flood" else 12]),
        "phase": phase,
        "label": kind,
        "packets_per_second": pps,
        "bytes_per_second": bps,
        "syn_ratio": syn_ratio,
        "ack_ratio": ack_ratio,
        "unique_ports": float(rng.integers(1, 4)),
        "active_connections": float(max(1, pps / 3)),
        "mean_packet_size": bps / pps if pps else 0.0,
        "tcp_ratio": 0.97,
        "udp_ratio": 0.03,
    }


def generate_ticket_sale_scenario(seed: int = 7) -> pd.DataFrame:
    """Arma el dataset completo de las 5 fases. Cada fila es un flujo
    agregado (misma granularidad que core.demo_data()), con una columna
    extra 'phase' que no usan los modelos pero sí el reproductor de la
    simulación para saber en qué momento de la historia está cada fila."""
    rng = np.random.default_rng(seed)

    rows: list[dict] = []
    for start, end, phase, legit_rate, legit_range, attack_rate, attack_range in PHASE_SPECS:
        for minute in range(start, end):
            ts = BASE_TIME + pd.Timedelta(minutes=minute)
            n_legit = int(rng.poisson(legit_rate))
            for _ in range(n_legit):
                pps = float(rng.uniform(*legit_range))
                rows.append(_legit_row(rng, ts, pps, phase))
            if attack_rate:
                n_attack = int(rng.poisson(attack_rate))
                for _ in range(n_attack):
                    pps = float(rng.uniform(*attack_range))
                    rows.append(_attack_row(rng, ts, pps, phase))

    df = pd.DataFrame(rows)
    df = df.sort_values("timestamp").reset_index(drop=True)
    df["phase"] = pd.Categorical(df["phase"], categories=PHASES, ordered=True)
    return df


@dataclass
class MitigatedScenario:
    data: pd.DataFrame
    threshold: float


def apply_scenario_mitigation(df: pd.DataFrame, threshold: float | None = None) -> MitigatedScenario:
    """Decide (o recibe) un umbral y lo aplica solo durante las fases en
    las que el sistema ya habría desplegado la política ("Mitigación
    activa" y "Recuperación"). Antes de eso -- durante el ataque mismo,
    antes de que alguien reaccione -- el tráfico llega íntegro al
    servidor; ese es justo el punto de la historia.

    El umbral, si no se da uno, se calcula con mitigation.py sobre la
    fase "Ataque DoS": es el umbral que el equipo habría calculado en
    cuanto vio los datos del ataque en curso.
    """
    out = df.copy()
    if threshold is None:
        attack_rows = out[out["phase"] == "Ataque DoS"]
        if attack_rows["label"].nunique() >= 2:
            mres = mitigation.simulate_threshold_curve(attack_rows)
            threshold = mres.recommended_threshold
        else:
            threshold = float(out["packets_per_second"].quantile(0.9))

    out["bloqueado"] = out["packets_per_second"] > threshold
    out["mitigacion_activa"] = out["phase"].isin(MITIGATION_PHASES)
    # Mientras la política está activa, lo bloqueado casi no llega al
    # servidor (un residual del 3% representa el costo de procesar y
    # descartar el paquete en el borde, no un filtrado perfecto).
    residual = np.where(out["bloqueado"] & out["mitigacion_activa"], 0.03, 1.0)
    out["carga_efectiva_pps"] = out["packets_per_second"] * residual

    return MitigatedScenario(data=out, threshold=float(threshold))


def phase_at(minute_offset: int) -> str:
    """Fase que le corresponde a un minuto del escenario, según PHASE_SPECS.
    Depende solo del reloj, no de cuántos flujos cayeron en ese minuto."""
    for start, end, phase, *_ in PHASE_SPECS:
        if start <= minute_offset < end:
            return phase
    return PHASES[-1]


def build_timeline(mitigated: pd.DataFrame) -> pd.DataFrame:
    """Agrega la simulación ya mitigada a exactamente TOTAL_MINUTES filas
    (una por minuto, aunque un minuto no tenga tráfico): carga bruta, carga
    efectiva y número de orígenes de ataque distintos. La fase sale del reloj
    (phase_at), así que la serie siempre tiene 60 puntos y el reproductor
    del dashboard nunca se queda sin fase en algún minuto."""
    work = mitigated.assign(minuto=mitigated["timestamp"].dt.floor("min"))
    is_attack = work["label"] != "Normal"
    grouped = work.groupby("minuto").agg(
        carga_bruta=("packets_per_second", "sum"),
        carga_efectiva=("carga_efectiva_pps", "sum"),
    )
    grouped["n_atacantes"] = work[is_attack].groupby("minuto")["source_ip"].nunique()

    grid = pd.date_range(BASE_TIME, periods=TOTAL_MINUTES, freq="1min", name="timestamp")
    timeline = grouped.reindex(grid).fillna(
        {"carga_bruta": 0.0, "carga_efectiva": 0.0, "n_atacantes": 0}
    )
    timeline["n_atacantes"] = timeline["n_atacantes"].astype(int)
    timeline = timeline.reset_index()

    offsets = ((timeline["timestamp"] - BASE_TIME) // pd.Timedelta(minutes=1)).astype(int)
    timeline["phase"] = pd.Categorical(
        [phase_at(int(o)) for o in offsets], categories=PHASES, ordered=True
    )
    return timeline


def detect_escalation(mitigated: pd.DataFrame, window_minutes: int = 3) -> pd.Timestamp | None:
    """Recorre la simulación minuto a minuto, igual que lo haría un
    analista mirando el dashboard en vivo, y usa risk.assess() (el mismo
    semáforo que ve el SOC) sobre una ventana móvil de los últimos
    `window_minutes`. Devuelve el primer instante en que el semáforo deja
    de marcar "Normal" -- el momento en que el sistema se habría dado
    cuenta."""
    minutes = sorted(mitigated["timestamp"].dt.floor("min").unique())
    for minute in minutes:
        window_start = minute - pd.Timedelta(minutes=window_minutes - 1)
        window = mitigated[(mitigated["timestamp"] >= window_start) & (mitigated["timestamp"] <= minute)]
        if len(window) < 5:
            continue
        result = risk.assess(window)
        if result.level != "Normal":
            return pd.Timestamp(minute)
    return None


def detect_confirmed_attack(mitigated: pd.DataFrame, window_minutes: int = 3, min_attack_fraction: float = 0.5) -> pd.Timestamp | None:
    """`detect_escalation` puede (con razón) dispararse con la sola
    apertura de venta: un repunte legítimo también se ve como un
    atípico estadístico. Esta función responde una pregunta más
    específica -- ¿cuándo las filas que el semáforo marcó como
    atípicas eran, de hecho, tráfico de ataque y no solo tráfico
    legítimo en alza? -- exigiendo que al menos `min_attack_fraction`
    de las filas marcadas en la ventana tengan una etiqueta distinta de
    "Normal". Es la diferencia entre "algo se ve raro" y "esto es un
    ataque", y es justo lo que combinar señales (incidents.py) resuelve
    en la práctica."""
    minutes = sorted(mitigated["timestamp"].dt.floor("min").unique())
    for minute in minutes:
        window_start = minute - pd.Timedelta(minutes=window_minutes - 1)
        window = mitigated[(mitigated["timestamp"] >= window_start) & (mitigated["timestamp"] <= minute)]
        if len(window) < 5:
            continue
        result = risk.assess(window)
        if result.level == "Normal" or not result.is_outlier.any():
            continue
        flagged = window.loc[result.is_outlier]
        attack_fraction = float((flagged["label"] != "Normal").mean())
        if attack_fraction >= min_attack_fraction:
            return pd.Timestamp(minute)
    return None

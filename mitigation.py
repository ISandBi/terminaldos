"""
mitigation.py
=============
Simulador de política de mitigación: "¿qué pasaría si bloqueáramos todo
origen que supere X paquetes/segundo?". No bloquea nada de verdad -- esto
corre contra datos ya capturados (CSV, PCAP o demo) y calcula, para una
rejilla de umbrales, cuánto tráfico se habría bloqueado y, cuando hay
columna 'label', cuánto de eso era tráfico legítimo (falsos positivos de
la política, no del modelo).

Es la pieza que convierte "aquí hay anomalías" en una decisión operativa:
qué umbral balancea bloquear ataque contra no afectar usuarios reales.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd


@dataclass
class ThresholdPoint:
    threshold: float
    pct_blocked: float
    n_blocked: int
    pct_legit_blocked: float | None
    n_legit_blocked: int | None


@dataclass
class MitigationResult:
    curve: pd.DataFrame
    recommended_threshold: float
    recommended_index: int
    has_labels: bool


def _is_attack(label: pd.Series) -> pd.Series:
    return label.astype(str).str.strip().str.lower() != "normal"


def simulate_threshold_curve(
    df: pd.DataFrame,
    metric: str = "packets_per_second",
    n_points: int = 30,
) -> MitigationResult:
    """Recorre una rejilla de umbrales entre el percentil 50 y el máximo
    de `metric`, y para cada uno calcula qué fracción del tráfico cae por
    encima (se "bloquea"). Si hay columna 'label', separa cuánto de lo
    bloqueado era tráfico Normal -- el costo de la política, no su
    beneficio."""
    values = df[metric].to_numpy()
    has_labels = "label" in df.columns

    lo = float(np.percentile(values, 50))
    hi = float(values.max())
    if hi <= lo:
        hi = lo + 1.0
    thresholds = np.linspace(lo, hi, n_points)

    is_attack = _is_attack(df["label"]) if has_labels else None

    rows = []
    for t in thresholds:
        blocked = values > t
        n_blocked = int(blocked.sum())
        pct_blocked = n_blocked / len(values) * 100 if len(values) else 0.0

        n_legit_blocked = None
        pct_legit_blocked = None
        if has_labels:
            legit_mask = ~is_attack.to_numpy()
            n_legit_blocked = int((blocked & legit_mask).sum())
            n_legit_total = int(legit_mask.sum())
            pct_legit_blocked = (
                n_legit_blocked / n_legit_total * 100 if n_legit_total else 0.0
            )

        rows.append(
            ThresholdPoint(
                threshold=float(t),
                pct_blocked=pct_blocked,
                n_blocked=n_blocked,
                pct_legit_blocked=pct_legit_blocked,
                n_legit_blocked=n_legit_blocked,
            )
        )

    curve = pd.DataFrame([r.__dict__ for r in rows])

    if has_labels:
        # El "mejor" umbral balancea bloquear ataque y no tocar tráfico
        # legítimo: minimiza (100 - pct_blocked_de_ataque) + pct_legit_blocked.
        # pct_blocked_de_ataque se aproxima con pct_blocked cuando la mayoría
        # de lo bloqueado es ataque; usamos el costo compuesto directamente.
        attack_total = int(is_attack.sum())
        pct_attack_blocked = []
        for t in thresholds:
            blocked = values > t
            n_attack_blocked = int((blocked & is_attack.to_numpy()).sum())
            pct_attack_blocked.append(
                n_attack_blocked / attack_total * 100 if attack_total else 0.0
            )
        curve["pct_attack_blocked"] = pct_attack_blocked
        cost = (100 - curve["pct_attack_blocked"]) + curve["pct_legit_blocked"]
        best_idx = int(cost.idxmin())
    else:
        # Sin etiquetas: el mejor punto por defecto es donde se bloquea
        # ~5% del tráfico -- un punto de partida conservador, no una
        # recomendación basada en evidencia de qué es ataque.
        best_idx = int((curve["pct_blocked"] - 5.0).abs().idxmin())

    return MitigationResult(
        curve=curve,
        recommended_threshold=float(curve.loc[best_idx, "threshold"]),
        recommended_index=best_idx,
        has_labels=has_labels,
    )


def apply_threshold(df: pd.DataFrame, threshold: float, metric: str = "packets_per_second") -> pd.DataFrame:
    """Aplica un umbral concreto y devuelve el DataFrame con una columna
    'bloqueado' (bool) -- para mostrar ejemplos concretos de qué se
    bloquearía con esa política, no solo el porcentaje agregado."""
    out = df.copy()
    out["bloqueado"] = out[metric] > threshold
    return out

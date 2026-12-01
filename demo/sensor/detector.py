"""
detector.py
===========
Regla de atípico para el sensor de la demostración. Un origen es atípico si
en su ventana de un segundo supera un mínimo absoluto de paquetes por segundo
y, además, supera varias veces la mediana de todos los orígenes de la ventana.
Es una regla simple y explicable; no sustituye a los modelos del dashboard.
"""

from __future__ import annotations

import pandas as pd

MIN_PPS = 200.0   # mínimo absoluto para considerar un origen
RATIO = 10.0      # veces la mediana de la ventana


def flag_sources(feats: pd.DataFrame) -> pd.DataFrame:
    """Filas de `feats` (una por origen) que cumplen la regla."""
    if feats.empty:
        return feats.iloc[0:0]
    pps = feats["packets_per_second"]
    base = max(float(pps.median()), 1.0)
    return feats[(pps >= MIN_PPS) & (pps >= RATIO * base)]


def window_stats(feats: pd.DataFrame) -> dict:
    """Valores de la ventana para la línea de estado del sensor."""
    if feats.empty:
        return {"origenes": 0, "pps_max": 0.0, "mediana": 0.0}
    pps = feats["packets_per_second"]
    return {"origenes": int(len(feats)), "pps_max": float(pps.max()), "mediana": float(pps.median())}

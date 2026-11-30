"""
explain.py
==========
Explicabilidad por evento: para una fila concreta ya clasificada por
XGBoost, calcula qué tanto empujó cada una de las nueve variables hacia
la clase predicha (valores SHAP vía TreeExplainer). Responde la pregunta
que un analista de SOC realmente hace: "¿por qué el modelo dice que esto
es un ataque?", no solo "el modelo dice que es un ataque".

Requiere el paquete `shap` (no está en el requirements.txt base porque es
pesado de instalar; se agrega aparte -- ver requirements.txt). Si no está
disponible, `explain_available()` lo indica para que el dashboard muestre
un aviso en vez de tronar.
"""

from __future__ import annotations

import importlib.util

import numpy as np
import pandas as pd

import core


def explain_available() -> bool:
    return importlib.util.find_spec("shap") is not None


def explain_rows(clf, df: pd.DataFrame, row_indices: list[int]) -> dict[int, pd.DataFrame]:
    """Para cada índice en `row_indices`, devuelve un DataFrame de 9 filas
    (una por feature) con su valor SHAP, ordenado de mayor a menor
    impacto absoluto. `clf` es el modelo XGBoost ya entrenado (el
    `xgb.XGBClassifier` que guarda `fit_classifier`, no el dict completo
    de resultados).

    El signo del valor SHAP es relativo a la clase que el propio modelo
    predijo para esa fila -- positivo empuja hacia esa clase, negativo en
    contra -- así que dos filas con la misma variable "alta" pueden tener
    signos distintos si fueron clasificadas en clases distintas."""
    import shap  # import perezoso: ver nota del módulo

    X = df.loc[row_indices, core.FEATURES].to_numpy()
    explainer = shap.TreeExplainer(clf)
    raw = explainer.shap_values(X)

    # XGBoost multiclase: shap_values puede venir como lista (una matriz
    # por clase) o como arreglo 3D (filas, features, clases), según la
    # versión de shap/xgboost. Normalizamos a "por fila, por clase".
    preds = clf.predict(X)

    results: dict[int, pd.DataFrame] = {}
    for local_i, row_idx in enumerate(row_indices):
        pred_class = int(preds[local_i])
        if isinstance(raw, list):
            values = raw[pred_class][local_i]
        elif raw.ndim == 3:
            values = raw[local_i, :, pred_class]
        else:
            values = raw[local_i]

        frame = pd.DataFrame(
            {
                "variable": core.FEATURES,
                "valor_shap": np.asarray(values).astype(float),
                "valor_original": df.loc[row_idx, core.FEATURES].to_numpy(dtype=float),
            }
        )
        frame["impacto_abs"] = frame["valor_shap"].abs()
        frame = frame.sort_values("impacto_abs", ascending=False).drop(columns="impacto_abs")
        results[row_idx] = frame.reset_index(drop=True)

    return results

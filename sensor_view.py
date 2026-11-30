"""
sensor_view.py
==============
Lee el registro que escribe el sensor de la demostración (demo/sensor/sensor.py)
y lo convierte en tablas para el dashboard. No se conecta al sensor: solo lee
el archivo demo/logs/alertas.log, que el contenedor deja en esa carpeta.
"""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd

LOG_PATH = Path(__file__).resolve().parent / "demo" / "logs" / "alertas.log"

COLUMNS = ["Hora", "Nivel", "Orígenes atípicos (%)", "Orígenes principales", "Paquetes en ventana"]

_ALERT = re.compile(
    r"^(\d{2}:\d{2}:\d{2}) ALERTA nivel=(\S+) atipicos=([\d.]+)% origenes=(.*?) paquetes_ventana=(\d+)$"
)


def parse_alerts(text: str) -> pd.DataFrame:
    """Convierte las líneas ALERTA en una tabla. Ignora cualquier otra línea."""
    rows = []
    for line in text.splitlines():
        m = _ALERT.match(line.strip())
        if m:
            rows.append({
                "Hora": m.group(1),
                "Nivel": m.group(2),
                "Orígenes atípicos (%)": float(m.group(3)),
                "Orígenes principales": m.group(4),
                "Paquetes en ventana": int(m.group(5)),
            })
    return pd.DataFrame(rows, columns=COLUMNS)


def last_status(text: str) -> str | None:
    """Última línea de estado del sensor (las que empiezan con [sensor])."""
    status = [line.strip() for line in text.splitlines() if line.strip().startswith("[sensor]")]
    return status[-1] if status else None


def read_log(path: Path = LOG_PATH) -> tuple[str | None, pd.DataFrame, bool]:
    """Devuelve (estado, alertas, existe_archivo)."""
    if not path.exists():
        return None, pd.DataFrame(columns=COLUMNS), False
    text = path.read_text(encoding="utf-8", errors="replace")
    return last_status(text), parse_alerts(text), True

"""
sensor.py
=========
Sensor en vivo para la demostración. Captura paquetes de una interfaz,
los agrupa en ventanas de tiempo, calcula por origen las métricas que usa el
detector y registra una alerta cuando risk.assess marca nivel Elevado o Crítico.

Solo observa: no bloquea ni envía nada. Escribe en stdout y en
/var/log/sensor/alertas.log.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from collections import defaultdict

import pandas as pd
from scapy.all import IP, TCP, UDP, AsyncSniffer

sys.path.insert(0, "/app")
import risk  # noqa: E402
import detector  # noqa: E402

IFACE = os.environ.get("SENSOR_IFACE", "eth0")
WINDOW = float(os.environ.get("SENSOR_WINDOW", "1.0"))
LOG_PATH = "/var/log/sensor/alertas.log"

_lock = threading.Lock()
_buffer: list[tuple] = []  # (src, proto, sport, length, syn, ack)
_windows_seen = [0]


def on_packet(pkt) -> None:
    if IP not in pkt:
        return
    ip = pkt[IP]
    length = len(pkt)
    if TCP in pkt:
        flags = int(pkt[TCP].flags)
        row = (ip.src, "TCP", pkt[TCP].sport, length, bool(flags & 0x02), bool(flags & 0x10))
    elif UDP in pkt:
        row = (ip.src, "UDP", pkt[UDP].sport, length, False, False)
    else:
        return
    with _lock:
        _buffer.append(row)


def window_features(rows: list[tuple], seconds: float) -> pd.DataFrame:
    """Las nueve métricas por origen, con la misma forma que flows_from_packets."""
    cols = ["source_ip", "packets_per_second", "bytes_per_second", "syn_ratio", "ack_ratio",
            "unique_ports", "active_connections", "mean_packet_size", "tcp_ratio", "udp_ratio"]
    groups: dict[str, list[tuple]] = defaultdict(list)
    for r in rows:
        groups[r[0]].append(r)
    out = []
    for src, g in groups.items():
        n = len(g)
        tcp = sum(1 for r in g if r[1] == "TCP")
        ports = len({r[2] for r in g})
        out.append({
            "source_ip": src,
            "packets_per_second": n / seconds,
            "bytes_per_second": sum(r[3] for r in g) / seconds,
            "syn_ratio": sum(1 for r in g if r[4]) / n,
            "ack_ratio": sum(1 for r in g if r[5]) / n,
            "unique_ports": float(ports),
            "active_connections": float(ports),
            "mean_packet_size": sum(r[3] for r in g) / n,
            "tcp_ratio": tcp / n,
            "udp_ratio": 1 - tcp / n,
        })
    return pd.DataFrame(out, columns=cols)


def log_alert(line: str) -> None:
    print(line, flush=True)
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def main() -> None:
    sniffer = AsyncSniffer(iface=IFACE, prn=on_packet, store=False)
    sniffer.start()
    log_alert(f"[sensor] capturando en {IFACE}, ventanas de {WINDOW:.1f} s")
    while True:
        time.sleep(WINDOW)
        with _lock:
            rows = _buffer[:]
            _buffer.clear()
        if not rows:
            continue
        window_end = time.time()
        feats = window_features(rows, WINDOW)
        hora = time.strftime("%H:%M:%S", time.localtime(window_end))

        flagged = detector.flag_sources(feats)
        res = risk.assess(feats)
        if not flagged.empty or res.level in ("Elevado", "Crítico"):
            if not flagged.empty:
                nivel = "Crítico"
                pct = 100.0 * len(flagged) / len(feats)
                top = ", ".join(flagged["source_ip"].astype(str).head(3))
            else:
                nivel = res.level
                pct = res.pct_outliers
                top = ", ".join(res.top_sources["source_ip"].astype(str).head(3)) if res.top_sources is not None and not res.top_sources.empty else "n/d"
            log_alert(
                f"{hora} ALERTA nivel={nivel} atipicos={pct:.1f}% origenes={top} "
                f"paquetes_ventana={len(rows)}"
            )

        # Línea de estado cada diez ventanas, para calibrar la regla.
        stats = detector.window_stats(feats)
        _windows_seen[0] += 1
        if _windows_seen[0] % 10 == 0:
            log_alert(
                f"[sensor] {hora} ventana: orígenes={stats['origenes']} "
                f"pps_max={stats['pps_max']:.0f} mediana={stats['mediana']:.1f}"
            )


if __name__ == "__main__":
    main()

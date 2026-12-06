"""
sensor.py
=========
Sensor en vivo para la demostración. Captura paquetes de una interfaz,
los agrupa en ventanas de tiempo, calcula por origen las métricas que usa el
detector y registra una alerta cuando se marca un origen como atípico.

Solo observa: no bloquea ni envía nada. Escribe en stdout y en
/var/log/sensor/alertas.log.

Registra una línea de estado CADA SEGUNDO, aunque no haya llegado ningún
paquete. Eso es intencional: si el conteo se queda en cero, el problema es
que el sensor no está viendo tráfico (capa de red), no que el detector sea
poco sensible. Las versiones anteriores solo registraban cuando llegaban
paquetes, y una ventana vacía no decía nada.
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

VERSION = 4  # sube este número cuando cambie sensor.py; ayuda a confirmar que el contenedor corre el código nuevo.

IFACE = os.environ.get("SENSOR_IFACE", "eth0")
WINDOW = float(os.environ.get("SENSOR_WINDOW", "1.0"))
CANARY_PORT = int(os.environ.get("CANARY_PORT", "9999"))
LOG_PATH = "/var/log/sensor/alertas.log"

_lock = threading.Lock()
_buffer: list[tuple] = []  # (src, proto, sport, length, syn, ack)
_raw_count = [0]       # cualquier paquete IP visto, sin filtrar (diagnóstico)
_nonip_count = [0]     # tramas que ni siquiera son IP (diagnóstico)
_canary_seen = [False]


def _try_disable_rp_filter() -> list[str]:
    """Best-effort: el filtro de ruta inversa puede descartar paquetes con IP
    de origen ajena a la subred del contenedor (los paquetes reproducidos
    traen IP de origen del dataset, no de la red Docker). Devuelve la lista de
    rutas que sí se pudieron escribir, para que main() registre un diagnóstico
    explícito en vez de fallar en silencio."""
    ok = []
    for path in (
        "/proc/sys/net/ipv4/conf/all/rp_filter",
        f"/proc/sys/net/ipv4/conf/{IFACE}/rp_filter",
        "/proc/sys/net/ipv4/conf/default/rp_filter",
    ):
        try:
            with open(path, "w") as fh:
                fh.write("0")
            ok.append(path)
        except OSError:
            pass
    return ok


def on_packet(pkt) -> None:
    if IP not in pkt:
        with _lock:
            _nonip_count[0] += 1
        return
    ip = pkt[IP]
    length = len(pkt)
    if UDP in pkt and pkt[UDP].dport == CANARY_PORT:
        with _lock:
            _canary_seen[0] = True
        return
    if TCP in pkt:
        flags = int(pkt[TCP].flags)
        row = (ip.src, "TCP", pkt[TCP].sport, length, bool(flags & 0x02), bool(flags & 0x10))
    elif UDP in pkt:
        row = (ip.src, "UDP", pkt[UDP].sport, length, False, False)
    else:
        with _lock:
            _raw_count[0] += 1
        return
    with _lock:
        _raw_count[0] += 1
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
    rp_ok = _try_disable_rp_filter()
    expected = 3
    if len(rp_ok) == expected:
        log_alert(f"[sensor] rp_filter desactivado en {len(rp_ok)}/{expected} rutas (all, {IFACE}, default).")
    else:
        log_alert(
            f"[sensor] AVISO: rp_filter solo se pudo desactivar en {len(rp_ok)}/{expected} rutas "
            f"({', '.join(rp_ok) if rp_ok else 'ninguna'}). Si el tráfico reproducido trae IP de "
            "origen ajena a la subred de Docker, el kernel puede seguir descartándolo como "
            "'spoofed'. Revisa que el servicio 'sensor' tenga cap_add NET_ADMIN y que "
            "'docker-compose.yml' incluya el sysctl rp_filter=0 en el servicio con el que comparte red."
        )
    sniffer = AsyncSniffer(iface=IFACE, prn=on_packet, store=False, promisc=True)
    sniffer.start()
    log_alert(f"[sensor] v{VERSION} capturando en {IFACE}, ventanas de {WINDOW:.1f} s")

    silent_windows = 0
    while True:
        time.sleep(WINDOW)
        with _lock:
            rows = _buffer[:]
            _buffer.clear()
            raw_total = _raw_count[0]
            nonip_total = _nonip_count[0]
            canary = _canary_seen[0]
            _canary_seen[0] = False

        hora = time.strftime("%H:%M:%S", time.localtime())

        if canary:
            log_alert(f"[sensor] {hora} PRUEBA DE CONECTIVIDAD RECIBIDA (puerto {CANARY_PORT}): el sensor sí ve el tráfico del reproductor.")

        if not rows:
            silent_windows += 1
            # Cada 5 s sin ningún paquete útil (IP TCP/UDP), un diagnóstico explícito.
            if silent_windows % 5 == 0:
                log_alert(
                    f"[sensor] {hora} sin paquetes IP útiles en los últimos {silent_windows} s "
                    f"(total_ip_vistos={raw_total}, tramas_no_ip={nonip_total}). "
                    "Si esto no cambia, el sensor no está viendo tráfico en la red: revisa que el "
                    "reproductor esté activo y que la red 'aislada' entregue los paquetes."
                )
            continue
        silent_windows = 0

        window_end = time.time()
        feats = window_features(rows, WINDOW)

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

        # Línea de estado cada segundo con tráfico: siempre visible, para calibrar la regla.
        stats = detector.window_stats(feats)
        log_alert(
            f"[sensor] {hora} ventana: orígenes={stats['origenes']} "
            f"pps_max={stats['pps_max']:.0f} mediana={stats['mediana']:.1f} "
            f"paquetes={len(rows)}"
        )


if __name__ == "__main__":
    main()

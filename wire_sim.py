"""
wire_sim.py
===========
Captura simulada, estilo Wireshark, para el sitio ficticio "TicketFlow Demo"
(ver scenario.SITE_NAME). No es una marca real ni infraestructura de nadie.

Qué hace:
1. Convierte los flujos del escenario (scenario.py) en paquetes sintéticos
   con las columnas que muestra Wireshark: No., tiempo, origen, destino,
   protocolo, longitud, banderas e información.
2. Cada paquete lleva un peso, que dice cuántos paquetes reales representa.
   Así el muestreo no cambia las tasas.
3. Vuelve a calcular las nueve métricas de flujo a partir de esos paquetes,
   igual que haría la ingesta de un PCAP real. El detector usa ese resultado.

No envía nada a ninguna red: solo produce tablas en memoria.
"""

from __future__ import annotations

import re

import numpy as np
import pandas as pd

import scenario

SITE_IP = "192.168.10.10"
SITE_PORT = 443
MAX_PACKETS_PER_FLOW = 12  # muestra por fila de flujo, para mantener la tabla manejable
COLUMNS = ["No.", "Tiempo", "Origen", "Destino", "Protocolo", "Puerto origen", "Longitud", "Banderas", "Peso", "Info"]


def _flags(rng: np.random.Generator, syn_ratio: float, ack_ratio: float, is_tcp: bool) -> str:
    if not is_tcp:
        return ""
    r = rng.random()
    if r < syn_ratio:
        return "SYN"
    if r < syn_ratio + ack_ratio:
        return "PSH, ACK" if rng.random() < 0.5 else "ACK"
    return "ACK"


def packets_from_minute(sim_df: pd.DataFrame, minute: pd.Timestamp, seed: int = 11) -> pd.DataFrame:
    """Paquetes sintéticos de un minuto del escenario, muestreados desde sus flujos."""
    rows = sim_df[sim_df["timestamp"].dt.floor("min") == minute]
    rng = np.random.default_rng(seed + int(minute.value // 60_000_000_000) % 100_000)
    out = []
    for _, f in rows.iterrows():
        total = int(round(f["packets_per_second"] * 60))  # paquetes reales del flujo en el minuto
        if total <= 0:
            continue
        n = min(MAX_PACKETS_PER_FLOW, total)
        weight = total / n
        is_tcp = f["tcp_ratio"] >= 0.5
        sport = int(rng.integers(20000, 60000))
        base_len = max(40, int(f["mean_packet_size"]))
        for _ in range(n):
            flags = _flags(rng, f["syn_ratio"], f["ack_ratio"], is_tcp)
            length = max(40, int(rng.normal(base_len, base_len * 0.1)))
            ts = minute + pd.Timedelta(milliseconds=int(rng.integers(0, 60000)))
            proto = "TCP" if is_tcp else "UDP"
            info = (f"{sport} → {SITE_PORT} [{flags}] Len={length - 54}" if is_tcp
                    else f"{sport} → {SITE_PORT} Len={length - 28}")
            out.append({
                "Tiempo": ts,
                "Origen": f["source_ip"],
                "Destino": SITE_IP,
                "Protocolo": proto,
                "Puerto origen": sport,
                "Longitud": length,
                "Banderas": flags,
                "Peso": round(weight, 2),
                "Info": info,
            })
    if not out:
        return pd.DataFrame(columns=COLUMNS)
    df = pd.DataFrame(out).sort_values("Tiempo").reset_index(drop=True)
    df.insert(0, "No.", range(1, len(df) + 1))
    df["Tiempo"] = df["Tiempo"].dt.strftime("%H:%M:%S.%f").str[:-3]
    return df


_TOKEN = re.compile(r"^\s*(ip\.src|ip\.dst|tcp\.flags\.syn|tcp\.flags\.ack|tcp|udp|frame\.len)\s*(==|>|<|>=|<=)?\s*(\S+)?\s*$")


def apply_filter(packets: pd.DataFrame, expr: str) -> tuple[pd.DataFrame, str | None]:
    """Filtro sencillo tipo Wireshark: condiciones unidas con 'and'.
    Soporta: ip.src == IP, ip.dst == IP, tcp, udp, tcp.flags.syn == 1,
    tcp.flags.ack == 1, frame.len > N. Devuelve (tabla, error)."""
    if not expr or not expr.strip():
        return packets, None
    result = packets
    for part in re.split(r"\s+and\s+", expr.strip()):
        m = _TOKEN.match(part)
        if not m:
            return packets.iloc[0:0], f"Filtro no reconocido: '{part.strip()}'"
        field, op, val = m.group(1), m.group(2), m.group(3)
        if field == "ip.src":
            if op != "==" or not val:
                return packets.iloc[0:0], "Usa: ip.src == <IP>"
            result = result[result["Origen"] == val]
        elif field == "ip.dst":
            if op != "==" or not val:
                return packets.iloc[0:0], "Usa: ip.dst == <IP>"
            result = result[result["Destino"] == val]
        elif field == "tcp":
            result = result[result["Protocolo"] == "TCP"]
        elif field == "udp":
            result = result[result["Protocolo"] == "UDP"]
        elif field in ("tcp.flags.syn", "tcp.flags.ack"):
            flag = "SYN" if field.endswith("syn") else "ACK"
            if val not in ("1", "0") or op not in (None, "=="):
                return packets.iloc[0:0], f"Usa: {field} == 1"
            has = result["Banderas"].str.contains(flag, regex=False)
            result = result[has] if val == "1" else result[~has]
        elif field == "frame.len":
            if op not in (">", "<", ">=", "<=") or not val or not val.isdigit():
                return packets.iloc[0:0], "Usa: frame.len > <bytes>"
            n = int(val)
            result = result[{">": result["Longitud"] > n, "<": result["Longitud"] < n,
                             ">=": result["Longitud"] >= n, "<=": result["Longitud"] <= n}[op]]
    return result, None


def flows_from_packets(packets: pd.DataFrame, minute: pd.Timestamp) -> pd.DataFrame:
    """Nueve métricas por origen, calculadas desde los paquetes (no desde los flujos originales).
    Usa el peso de cada paquete para que las tasas coincidan con el volumen real."""
    cols = ["source_ip", "packets_per_second", "bytes_per_second", "syn_ratio", "ack_ratio",
            "unique_ports", "active_connections", "mean_packet_size", "tcp_ratio", "udp_ratio"]
    if packets.empty:
        return pd.DataFrame(columns=cols)
    p = packets.copy()
    p["tcp"] = p["Protocolo"] == "TCP"
    p["syn"] = p["Banderas"].str.contains("SYN", regex=False) & p["tcp"]
    p["ack"] = p["Banderas"].str.contains("ACK", regex=False) & p["tcp"]
    p["w_len"] = p["Longitud"] * p["Peso"]
    rows = []
    for src, g in p.groupby("Origen"):
        w = g["Peso"].sum()
        rows.append({
            "source_ip": src,
            "packets_per_second": w / 60,
            "bytes_per_second": g["w_len"].sum() / 60,
            "syn_ratio": (g["Peso"] * g["syn"]).sum() / w,
            "ack_ratio": (g["Peso"] * g["ack"]).sum() / w,
            "unique_ports": float(g["Puerto origen"].nunique()),
            "active_connections": float(g["Puerto origen"].nunique()),
            "mean_packet_size": g["w_len"].sum() / w,
            "tcp_ratio": (g["Peso"] * g["tcp"]).sum() / w,
            "udp_ratio": 1 - (g["Peso"] * g["tcp"]).sum() / w,
        })
    return pd.DataFrame(rows, columns=cols)


# ---------------------------------------------------------------------------
# Cabeceras reales (sin enviar nada): Ethernet II, IPv4 y TCP/UDP con checksums
# calculados. Así el panel de bytes muestra bytes verificables, no texto.
# ---------------------------------------------------------------------------

import hashlib
import struct

SERVER_IP = SITE_IP


def _ip_bytes(ip: str) -> bytes:
    return bytes(int(octet) for octet in ip.split("."))


def _mac_for(ip: str) -> bytes:
    """MAC sintética, de administración local (02:..), derivada de la IP."""
    return bytes([0x02, 0x00]) + hashlib.sha256(ip.encode()).digest()[:4]


def _ttl_for(ip: str) -> int:
    return 48 + hashlib.sha256(("ttl" + ip).encode()).digest()[0] % 16


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def packet_bytes(row) -> bytes:
    """Bytes de un paquete de la tabla: Ethernet II + IPv4 + TCP/UDP + relleno."""
    no = int(row["No."])
    frame_len = max(54, int(row["Longitud"]))
    is_tcp = row["Protocolo"] == "TCP"
    proto = 6 if is_tcp else 17
    src, dst = str(row["Origen"]), str(row["Destino"])
    sport, dport = int(row["Puerto origen"]), SITE_PORT
    flags = str(row["Banderas"])

    ip_total = frame_len - 14
    l4_len = ip_total - 20
    ident = (no * 7919) & 0xFFFF
    ttl = _ttl_for(src)
    src_b, dst_b = _ip_bytes(src), _ip_bytes(dst)

    # Segmento de transporte sin checksum, con relleno cero.
    if is_tcp:
        seq = (no * 1461) & 0xFFFFFFFF
        ack_no = ((seq + 1) & 0xFFFFFFFF) if "ACK" in flags else 0
        flag_byte = (0x02 if "SYN" in flags else 0) | (0x08 if "PSH" in flags else 0) | (0x10 if "ACK" in flags else 0)
        seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack_no, 0x50, flag_byte, 64240, 0, 0)
        seg += b"\x00" * (l4_len - 20)
        cs_offset = 16
    else:
        seg = struct.pack("!HHHH", sport, dport, l4_len, 0)
        seg += b"\x00" * (l4_len - 8)
        cs_offset = 6

    pseudo = src_b + dst_b + struct.pack("!BBH", 0, proto, l4_len)
    l4_cs = _checksum(pseudo + seg)
    if not is_tcp and l4_cs == 0:
        l4_cs = 0xFFFF
    seg = seg[:cs_offset] + struct.pack("!H", l4_cs) + seg[cs_offset + 2:]

    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, ident, 0x4000, ttl, proto, 0, src_b, dst_b)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", _checksum(ip_hdr)) + ip_hdr[12:]

    eth = _mac_for(dst) + _mac_for(src) + struct.pack("!H", 0x0800)
    return eth + ip_hdr + seg


def hexdump(data: bytes) -> str:
    """Volcado hexadecimal con desplazamiento y columna ASCII, como en Wireshark."""
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:04x}  {hex_part}  {ascii_part}")
    return "\n".join(lines)


def packet_details(row, weight: float | None = None) -> str:
    """Árbol de detalle del paquete, leído de sus propios bytes."""
    data = packet_bytes(row)
    frame_len = len(data)
    eth_src = ":".join(f"{b:02x}" for b in data[6:12])
    eth_dst = ":".join(f"{b:02x}" for b in data[0:6])
    ip = data[14:34]
    total_len, ident, _, ttl, proto, ip_cs = struct.unpack("!HHHBBH", ip[2:12])
    ip_ok = _checksum(ip) == 0
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    l4 = data[34:]
    sport, dport = struct.unpack("!HH", l4[:4])
    lines = [
        f"▾ Frame {int(row['No.'])}: {frame_len} bytes on wire ({frame_len * 8} bits)",
        f"▾ Ethernet II, Src: {eth_src}, Dst: {eth_dst}",
        f"▾ Internet Protocol Version 4, Src: {src}, Dst: {dst}",
        f"      Total Length: {total_len}",
        f"      Identification: 0x{ident:04x}",
        f"      Time to Live: {ttl}",
        f"      Protocol: {'TCP (6)' if proto == 6 else 'UDP (17)'}",
        f"      Header checksum: 0x{ip_cs:04x} [{'correcto' if ip_ok else 'incorrecto'}]",
    ]
    if proto == 6:
        seq, _ack = struct.unpack("!II", l4[4:12])
        flag_byte = l4[13]
        names = [n for bit, n in ((0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST")) if flag_byte & bit]
        lines += [
            f"▾ Transmission Control Protocol, Src Port: {sport}, Dst Port: {dport}",
            f"      Sequence Number: {seq}",
            f"      Flags: 0x{flag_byte:03x} ({', '.join(names) or 'ninguna'})",
        ]
    else:
        udp_len = struct.unpack("!H", l4[4:6])[0]
        lines += [
            f"▾ User Datagram Protocol, Src Port: {sport}, Dst Port: {dport}",
            f"      Length: {udp_len}",
        ]
    if weight is not None:
        lines.append(f"  Peso de muestreo (simulación): cada paquete representa {weight:g} paquetes reales")
    lines.append("  Datos sintéticos de TicketFlow Demo. Ningún paquete se envía a una red.")
    return "\n".join(lines)


def row_css(row) -> list[str]:
    """Colores de fila inspirados en las reglas por defecto de Wireshark:
    SYN sin ACK en gris, TCP en lila, UDP en azul claro."""
    flags = str(row["Banderas"])
    if row["Protocolo"] == "UDP":
        bg = "#daeeff"
    elif "SYN" in flags and "ACK" not in flags:
        bg = "#a0a0a0"
    else:
        bg = "#e7e6ff"
    return [f"background-color: {bg}; color: #000000"] * len(row)

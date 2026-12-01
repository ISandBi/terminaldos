"""
reproducir.py
=============
Reproduce dentro de la red aislada una captura PCAP ya grabada, redirigiendo
sus paquetes IPv4 hacia el servidor víctima. No genera tráfico nuevo.

Lee el archivo registro por registro, reescribe la dirección de destino,
recalcula las sumas de verificación IPv4 y TCP/UDP, y envía cada paquete con
un socket raw. No usa scapy: parsear cada paquete con scapy era demasiado lento.
"""

from __future__ import annotations

import os
import socket
import struct
import time

VERSION = 2  # sube este número cuando cambie reproducir.py.

ETHERTYPE_IPV4 = b"\x08\x00"
PROTO_TCP, PROTO_UDP = 6, 17


def checksum(data: bytes) -> int:
    """Suma de verificación de Internet (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def rewrite_ipv4(ip: bytes, victim: str) -> bytes | None:
    """Devuelve el paquete IPv4 con destino = víctima y sumas recalculadas.
    Devuelve None si el paquete no es IPv4 TCP/UDP válido."""
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    total_len = struct.unpack("!H", ip[2:4])[0]
    if ihl < 20 or total_len < ihl or total_len > len(ip):
        return None
    proto = ip[9]
    pkt = bytearray(ip[:total_len])
    pkt[16:20] = socket.inet_aton(victim)
    pkt[10:12] = b"\x00\x00"
    pkt[10:12] = struct.pack("!H", checksum(bytes(pkt[:ihl])))

    if proto in (PROTO_TCP, PROTO_UDP):
        min_len = 20 if proto == PROTO_TCP else 8
        l4_len = total_len - ihl
        if l4_len < min_len:
            return None
        off = 16 if proto == PROTO_TCP else 6  # posición de la suma dentro del segmento
        seg = bytearray(pkt[ihl:])
        seg[off:off + 2] = b"\x00\x00"
        pseudo = bytes(pkt[12:16]) + bytes(pkt[16:20]) + struct.pack("!BBH", 0, proto, l4_len)
        cs = checksum(pseudo + bytes(seg))
        if proto == PROTO_UDP and cs == 0:
            cs = 0xFFFF
        seg[off:off + 2] = struct.pack("!H", cs)
        pkt[ihl:] = seg
    return bytes(pkt)


def iter_pcap(path: str):
    """Lee un PCAP clásico (Ethernet) y entrega (tiempo_en_segundos, bytes_del_frame)."""
    with open(path, "rb") as fh:
        gh = fh.read(24)
        if gh[:4] == b"\xd4\xc3\xb2\xa1":
            end = "<"
        elif gh[:4] == b"\xa1\xb2\xc3\xd4":
            end = ">"
        else:
            raise ValueError("Formato no soportado: convierte la captura a PCAP clásico con recortar.py.")
        linktype = struct.unpack(end + "I", gh[20:24])[0]
        if linktype != 1:
            raise ValueError(f"Solo se soporta Ethernet (linktype 1); el archivo tiene {linktype}.")
        while True:
            hdr = fh.read(16)
            if len(hdr) < 16:
                break
            sec, usec, incl, _orig = struct.unpack(end + "IIII", hdr)
            data = fh.read(incl)
            yield sec + usec / 1e6, data


def send_canary(victim: str, port: int, count: int = 5) -> None:
    """Prueba de conectividad con un socket UDP normal, sin IP falsificada.
    Si el sensor no ve ni esto, el problema es de red (Docker/bridge), no de
    la reescritura de paquetes. Usa un socket aparte: no requiere NET_RAW."""
    print(f"[reproductor] enviando {count} paquetes de prueba a {victim}:{port} (conectividad básica)", flush=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for i in range(count):
            s.sendto(f"SISTEMA_DOS_CANARY_{i}".encode(), (victim, port))
            time.sleep(0.2)
    except OSError as exc:
        print(f"[reproductor] AVISO: la prueba de conectividad falló: {exc}", flush=True)
    finally:
        s.close()


def main() -> None:
    victim = os.environ["VICTIMA_IP"]
    path = os.environ["PCAP"]
    max_packets = int(os.environ.get("MAX_PACKETS", "250000"))
    speed = float(os.environ.get("SPEED", "1"))
    canary_port = int(os.environ.get("CANARY_PORT", "9999"))
    # Las capturas de CIC traen registros con descarga/envío agrupados (TSO/GRO) de más
    # de 1500 bytes; la red no los acepta tal cual, así que se omiten y se cuentan.
    mtu = int(os.environ.get("MTU", "1500"))

    print(f"[reproductor] v{VERSION} leyendo {path} (máximo {max_packets} paquetes IPv4)", flush=True)
    send_canary(victim, canary_port)

    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)

    t0 = None
    wall0 = 0.0
    sent = 0
    skipped = 0
    first_error: str | None = None
    for t, frame in iter_pcap(path):
        if sent >= max_packets:
            break
        if frame[12:14] != ETHERTYPE_IPV4:
            continue
        ip = rewrite_ipv4(frame[14:], victim)
        if ip is None:
            continue
        if len(ip) > mtu:
            skipped += 1
            continue
        if t0 is None:
            t0, wall0 = t, time.monotonic()
        if speed > 0:
            delay = (wall0 + (t - t0) / speed) - time.monotonic()
            if delay > 0.002:
                time.sleep(delay)
        try:
            sock.sendto(ip, (victim, 0))
        except OSError as exc:
            skipped += 1
            if first_error is None:
                first_error = str(exc)
                print(f"[reproductor] AVISO: primer error al enviar: {exc} (se seguirán omitiendo paquetes similares)", flush=True)
            continue
        sent += 1
        if sent % 25000 == 0:
            print(f"[reproductor] {sent} paquetes enviados", flush=True)

    print(f"[reproductor] terminado: {sent} paquetes enviados a {victim}, {skipped} omitidos"
          + (f" (primer error: {first_error})" if first_error else ""), flush=True)


if __name__ == "__main__":
    main()

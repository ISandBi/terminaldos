"""
reproducir.py
=============
Reproduce dentro de la red aislada una captura PCAP ya grabada, redirigiendo
sus paquetes IPv4 hacia el servidor víctima. Lee el archivo de forma continua,
sin cargarlo completo en memoria. Solo reproduce archivos de /capturas.
"""

import os
import time

from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP
from scapy.sendrecv import send

VICTIMA = os.environ["VICTIMA_IP"]
PCAP = os.environ["PCAP"]
MAX_PACKETS = int(os.environ.get("MAX_PACKETS", "250000"))
SPEED = float(os.environ.get("SPEED", "1"))

print(f"[reproductor] leyendo {PCAP} (máximo {MAX_PACKETS} paquetes IPv4)", flush=True)

last_time = None
sent = 0
for pkt in PcapReader(PCAP):
    if sent >= MAX_PACKETS:
        break
    if IP not in pkt:
        continue
    ip = pkt[IP]
    ip.dst = VICTIMA
    for field in ("chksum", "len"):
        if hasattr(ip, field):
            delattr(ip, field)
    if TCP in pkt:
        del pkt[TCP].chksum
    if UDP in pkt:
        del pkt[UDP].chksum
    t = float(pkt.time)
    if last_time is not None and SPEED > 0:
        gap = (t - last_time) / SPEED
        if 0 < gap < 5:
            time.sleep(gap)
    last_time = t
    send(ip, verbose=False)
    sent += 1
    if sent % 25000 == 0:
        print(f"[reproductor] {sent} paquetes enviados", flush=True)

print(f"[reproductor] terminado: {sent} paquetes enviados a {VICTIMA}", flush=True)
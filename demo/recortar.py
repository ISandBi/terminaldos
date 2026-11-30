import struct, datetime

SRC = r"C:\Users\52551\Downloads\demo.pcap"
DST = r"F:\sistema_dos\demo\capturas\demo.pcap"
inicio = datetime.datetime(2017, 7, 7, 12, 56).timestamp()
fin = datetime.datetime(2017, 7, 7, 12, 59, 30).timestamp()

n = 0
with open(SRC, "rb") as fi, open(DST, "wb") as fo:
    # Encabezado pcap clásico: Ethernet, microsegundos
    fo.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    while True:
        hdr = fi.read(8)
        if len(hdr) < 8:
            break
        btype, blen = struct.unpack("<II", hdr)
        body = fi.read(blen - 8)
        if btype == 6:  # Enhanced Packet Block
            _ifid, ts_hi, ts_lo, caplen, origlen = struct.unpack("<IIIII", body[:20])
            t = ((ts_hi << 32) | ts_lo) / 1e6
            if inicio <= t <= fin:
                sec = int(t)
                usec = int(round((t - sec) * 1e6))
                fo.write(struct.pack("<IIII", sec, usec, caplen, origlen))
                fo.write(body[20:20 + caplen])
                n += 1
print(n, "paquetes escritos")
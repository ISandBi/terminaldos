import collections, datetime
from scapy.utils import PcapNgReader

c = collections.Counter()
first = {}
for p in PcapNgReader(r"C:\Users\52551\Downloads\demo.pcap"):
    raw = bytes(p)
    if len(raw) < 34 or raw[12:14] != b"\x08\x00":
        continue
    src = ".".join(str(b) for b in raw[26:30])
    c[src] += 1
    first.setdefault(src, float(p.time))

for src, n in c.most_common(10):
    print(src, n, datetime.datetime.fromtimestamp(first[src]))
"""
lab_linux.py
============
Comandos de Linux de análisis defensivo (ss, netstat, iptables -L, tail,
grep, wc, head, sort, uniq) SIMULADOS sobre los registros sintéticos de
scenario.py. Su salida imita el formato real, pero no ejecuta nada del
sistema operativo ni toca la red.

Todas las cifras salen de los mismos registros que el panel del SOC, así
que los comandos y el tablero coinciden. El prefijo de cada respuesta
indica que es simulación.
"""

from __future__ import annotations

import shlex

import pandas as pd

import scenario
import soc_view

BANNER = "[SIMULADO - datos sintéticos del escenario]"
SERVICE = f"{soc_view.SERVICE_IP}:{soc_view.SERVICE_PORT}"
LOG_PATH = "/var/log/sistema_dos/flujos.log"

LINUX_CMDS = {"ss", "netstat", "iptables", "tail", "grep", "wc", "head", "sort", "uniq", "uptime",
             "dmesg", "journalctl", "top", "free", "sysctl", "sistema-dos", "alerta"}


def _window(sim: pd.DataFrame, minute: pd.Timestamp) -> pd.DataFrame:
    return soc_view._window(sim, minute)


def _is_syn(row) -> bool:
    return row["syn_ratio"] >= 0.5 and row["ack_ratio"] < 0.15


def _ss(sim, minute, args) -> list[str]:
    win = _window(sim, minute)
    syn = win[(win["syn_ratio"] >= 0.5) & (win["ack_ratio"] < 0.15)]
    est = win.drop(syn.index)
    if "-s" in args:
        n_syn = int(syn["active_connections"].sum())
        n_est = int(est["active_connections"].sum())
        return [
            "Total: " + str(n_syn + n_est + 2),
            f"TCP:   {n_syn + n_est} (estab {n_est}, synrecv {n_syn}, timewait 0)",
        ]
    state = "established"
    frame = est
    if "syn-recv" in args:
        state, frame = "syn-recv", syn
    lines = ["State      Recv-Q Send-Q Local Address:Port  Peer Address:Port"]
    per = frame.groupby("source_ip")["active_connections"].sum().sort_values(ascending=False).head(15)
    for i, (src, n) in enumerate(per.items()):
        for k in range(max(1, int(n) // 40)):
            port = 40000 + (i * 97 + k * 13) % 25000
            lines.append(f"{state.upper():<10} 0      0      {SERVICE}  {src}:{port}")
    return lines


def _netstat(sim, minute) -> list[str]:
    """netstat usa nombres de estado con guion bajo (SYN_RECV, ESTABLISHED)."""
    win = _window(sim, minute)
    syn = win[(win["syn_ratio"] >= 0.5) & (win["ack_ratio"] < 0.15)]
    est = win.drop(syn.index)
    lines = ["Proto Recv-Q Send-Q Local Address           Foreign Address         State"]
    for frame, state in ((syn, "SYN_RECV"), (est, "ESTABLISHED")):
        per = frame.groupby("source_ip")["active_connections"].sum().sort_values(ascending=False).head(15)
        for i, (src, n) in enumerate(per.items()):
            for k in range(max(1, int(n) // 40)):
                port = 40000 + (i * 97 + k * 13) % 25000
                lines.append(f"tcp        0      0 {SERVICE:<23} {src}:{port:<8} {state}")
    return lines


def _iptables(sim, minute, mitigating, threshold) -> list[str]:
    win = _window(sim, minute)
    dropped = win[win["packets_per_second"] > threshold] if mitigating else win.iloc[0:0]
    pkts = int(dropped["packets_per_second"].sum())
    byts = int(dropped["bytes_per_second"].sum())
    return [
        "Chain INPUT (policy ACCEPT)",
        "num   pkts bytes target     prot opt in     out     source               destination",
        "1        0     0 ACCEPT     tcp  --  *      *       0.0.0.0/0            192.168.10.10  tcp dpt:443",
        "",
        "Chain RATE-LIMIT (1 references)",
        "num   pkts bytes target     prot opt in     out     source               destination",
        f"1   {pkts:>6} {byts:>9} DROP       tcp  --  *      *       0.0.0.0/0            192.168.10.10  tcp dpt:443 limit: above {threshold:,.0f}pps",
    ]


def _log_lines(sim, minute) -> list[str]:
    rows = sim[sim["timestamp"].dt.floor("min") <= minute].sort_values("timestamp")
    rows = rows[rows["timestamp"] > minute - pd.Timedelta(minutes=10)]
    out = []
    for _, r in rows.iterrows():
        proto = "TCP" if r["tcp_ratio"] >= 0.5 else "UDP"
        flag = "SYN" if _is_syn(r) else "EST"
        out.append(
            f"{r['timestamp']:%Y-%m-%dT%H:%M:%S}Z src={r['source_ip']} dst={SERVICE} "
            f"proto={proto} flags={flag} pps={r['packets_per_second']:.0f}"
        )
    return out


ATTACK_PHASES = {"Ataque DoS", "Mitigación activa"}


def _timeline_until(sim, clock) -> pd.DataFrame:
    tl = scenario.build_timeline(sim)
    return tl[tl["timestamp"] <= clock]


def _dmesg(sim, clock) -> list[str]:
    tl = _timeline_until(sim, clock)
    out = []
    for _, r in tl.iterrows():
        if r["phase"] in ATTACK_PHASES and r["n_atacantes"] > 0:
            sec = 1234.5 + (r["timestamp"] - scenario.BASE_TIME).total_seconds()
            out.append(f"[{sec:>10.6f}] TCP: request_sock_TCP: Possible SYN flooding on port 443. "
                       "Sending cookies.  Check SNMP counters.")
    return out or ["(sin mensajes del kernel en el periodo)"]


def _journal(sim, clock, since: pd.Timestamp, console) -> list[str]:
    tl = _timeline_until(sim, clock)
    tl = tl[tl["timestamp"] >= since]
    out = []
    for _, r in tl.iterrows():
        bruta = r["carga_bruta"]
        level = "CRIT" if bruta > 20000 else ("WARN" if bruta > 2000 else "INFO")
        ts = f"{r['timestamp']:%b %d %H:%M:%S}"
        out.append(f"{ts} sistema-dos-srv sistema-dos[812]: {level} carga={bruta:,.0f} pps "
                   f"atacantes={r['n_atacantes']} fase={r['phase']}")
        if console._is_mitigating(r["timestamp"]) and (r["timestamp"] - scenario.BASE_TIME) == pd.Timedelta(minutes=console.mitigating_from):
            out.append(f"{ts} sistema-dos-srv sistema-dos[812]: POLÍTICA umbral {console.threshold:,.0f} pps ACTIVADA")
    return out or ["-- Sin entradas en el rango --"]


def _top(sim, clock) -> list[str]:
    tl = _timeline_until(sim, clock)
    last = tl.iloc[-1] if len(tl) else None
    bruta = float(last["carga_bruta"]) if last is not None else 0.0
    load = bruta / 25000
    head = [f"top - {clock:%H:%M:%S} up 13 days,  load average: {load:.2f}, {load * 0.8:.2f}, {load * 0.6:.2f}",
            "PID   USER      %CPU  %MEM  COMMAND"]
    procs = [
        (1834, "www-data", min(96.0, bruta / 700), 9.4, "nginx: worker"),
        (812, "sistema-dos", min(60.0, 2 + bruta / 2500), 4.1, "python sistema_dos"),
        (2210, "root", min(40.0, bruta / 1500), 0.2, "ksoftirqd/0"),
        (401, "root", 0.3, 0.1, "sshd"),
    ]
    rows = [f"{pid:<5} {user:<9} {cpu:>5.1f} {mem:>5.1f}  {cmd}" for pid, user, cpu, mem, cmd in sorted(procs, key=lambda x: -x[2])]
    return head + rows


def _free(sim, clock) -> list[str]:
    win = soc_view._window(sim, clock)
    conns = float(win["active_connections"].sum()) if len(win) else 0.0
    used = min(7900, int(1400 + conns / 40))
    return ["              total        used        free",
            f"Mem:          8192        {used:>5}        {8192 - used:>5}"]


def _sistema_dos(sim, clock, threshold, mitigating) -> list[str]:
    import risk
    win = soc_view._window(sim, clock)
    if win.empty:
        return ["Sin datos en la ventana."]
    res = risk.assess(win)
    lines = [f"sistema-dos {clock:%H:%M}  estado: {res.level.upper()}",
             f"Atípicos: {res.pct_outliers:.1f}%",
             res.recommendation]
    if mitigating:
        lines.append(f"Política de umbral activa: {threshold:,.0f} pps por flujo")
    return lines


def _alerta(sim, clock) -> list[str]:
    tl = _timeline_until(sim, clock)
    if tl.empty:
        return ["Sin alertas activas."]
    bruta = float(tl.iloc[-1]["carga_bruta"])
    if bruta > 20000:
        msg = f"ALERTA CRÍTICA  carga={bruta:,.0f} pps"
        bar = "=" * (len(msg) + 4)
        return [bar, f"| {msg} |", bar, "Acción sugerida: verificar política de umbral (comando: sistema-dos estado)."]
    return ["Sin alertas activas."]


def _sysctl_backlog() -> list[str]:
    return ["net.ipv4.tcp_max_syn_backlog = 512"]


def _listen_queue(sim, clock) -> list[str]:
    win = soc_view._window(sim, clock)
    syn = win[(win["syn_ratio"] >= 0.5) & (win["ack_ratio"] < 0.15)]
    recv = min(512, int(syn["active_connections"].sum()))
    return ["State   Recv-Q  Send-Q  Local Address:Port",
            f"LISTEN  {recv:<7} 511     192.168.10.10:443"]


def _apply_pipe(lines: list[str], stage: list[str]) -> list[str]:
    cmd, args = stage[0], stage[1:]
    if cmd == "grep":
        ignore = "-i" in args
        count = "-c" in args
        words = [a for a in args if not a.startswith("-") and not a.startswith("/")]
        pat = words[0] if words else ""
        if ignore:
            res = [ln for ln in lines if pat.lower() in ln.lower()]
        else:
            res = [ln for ln in lines if pat in ln]
        return [str(len(res))] if count else res
    if cmd == "wc":
        return [str(len(lines))]
    if cmd == "head":
        n = int(args[args.index("-n") + 1]) if "-n" in args else 10
        return lines[:n]
    if cmd == "tail":
        n = int(args[args.index("-n") + 1]) if "-n" in args else 10
        return lines[-n:]
    if cmd == "sort":
        return sorted(lines, reverse="-r" in args or "-rn" in args)
    if cmd == "uniq":
        counts: dict[str, int] = {}
        for ln in lines:
            counts[ln] = counts.get(ln, 0) + 1
        return [f"{c:>7} {ln}" for ln, c in counts.items()]
    return [f"sh: {cmd}: no se puede usar en pipe"]


def run(console, line: str) -> str:
    """Ejecuta una línea de comandos Linux simulada. `console` es un LabConsole."""
    sim, threshold = console.sim, console.threshold
    minute = console.clock
    try:
        parts = shlex.split(line)
    except ValueError as exc:
        return f"sh: error de sintaxis: {exc}"
    # Separa por pipes respetando comillas simples de shlex
    stages, cur = [], []
    for tok in parts:
        if tok == "|":
            stages.append(cur)
            cur = []
        else:
            cur.append(tok)
    stages.append(cur)
    head_cmd, head_args = stages[0][0], stages[0][1:]
    mitigating = console._is_mitigating(minute)

    if head_cmd == "uptime":
        out = [f" {minute:%H:%M}:00 up 13 days, 4:21,  1 user,  load average: {len(_window(sim, minute)) / 40:.2f}"]
    elif head_cmd == "ss" and "-lnt" in head_args:
        out = _listen_queue(sim, minute)
    elif head_cmd == "ss":
        out = _ss(sim, minute, head_args)
    elif head_cmd == "netstat":
        out = _netstat(sim, minute)
    elif head_cmd == "iptables":
        if "-L" not in head_args:
            return "iptables: uso soportado en el simulador: iptables -L -n -v"
        out = _iptables(sim, minute, mitigating, threshold)
    elif head_cmd == "tail":
        out = _log_lines(sim, minute)
        n = int(head_args[head_args.index("-n") + 1]) if "-n" in head_args else 10
        out = out[-n:]
    elif head_cmd == "grep":
        out = _log_lines(sim, minute)
        out = _apply_pipe(out, stages[0])
    elif head_cmd == "dmesg":
        out = _dmesg(sim, minute)
    elif head_cmd == "journalctl":
        since = pd.Timestamp("2026-11-27 20:00:00")
        if "--since" in head_args:
            hhmm = head_args[head_args.index("--since") + 1]
            since = pd.Timestamp(f"2026-11-27 {hhmm}:00")
        out = _journal(sim, minute, since, console)
    elif head_cmd == "top":
        out = _top(sim, minute)
    elif head_cmd == "free":
        out = _free(sim, minute)
    elif head_cmd == "sysctl":
        out = _sysctl_backlog()
    elif head_cmd == "sistema-dos":
        out = _sistema_dos(sim, minute, threshold, mitigating) if head_args[:1] == ["estado"] else ["uso: sistema-dos estado"]
    elif head_cmd == "alerta":
        out = _alerta(sim, minute)

    else:
        out = [f"{head_cmd}: comando no simulado en este laboratorio"]

    for stage in stages[1:]:
        if not stage:
            return "sh: comando vacío después de |"
        out = _apply_pipe(out, stage)
    return "\n".join([BANNER] + out)


# Guía de comandos para el panel lateral del laboratorio.
# Cada entrada: comando exacto, qué hace, qué buscar en la salida.
LINUX_CATALOG = [
    {
        "cmd": "dmesg | tail -n 4",
        "titulo": "El kernel avisa del ataque",
        "que_hace": "Lee los mensajes del kernel. Linux escribe aquí cuando su cola de conexiones se llena.",
        "buscar": "Possible SYN flooding: el kernel empezó a responder con cookies SYN para aguantar la carga.",
    },
    {
        "cmd": "ss -lnt",
        "titulo": "Cola de escucha del puerto 443",
        "que_hace": "Muestra cuántas conexiones esperan en la cola del servicio web.",
        "buscar": "Recv-Q cerca de 512 significa que la cola está llena y el servicio ya no acepta clientes.",
    },
    {
        "cmd": "sysctl net.ipv4.tcp_max_syn_backlog",
        "titulo": "Tamaño máximo de la cola SYN",
        "que_hace": "Consulta el límite de conexiones semiabiertas que el kernel acepta.",
        "buscar": "Compara este límite con el número de SYN-RECV para saber cuánto margen queda.",
    },
    {
        "cmd": "top -b -n 1 | head -n 6",
        "titulo": "Quién consume el servidor",
        "que_hace": "Muestra los procesos con más uso de CPU y memoria en este instante.",
        "buscar": "Si nginx o ksoftirqd dominan el CPU, el ataque está saturando la red y el servicio.",
    },
    {
        "cmd": "free -m",
        "titulo": "Memoria del servidor",
        "que_hace": "Resume la memoria usada y libre.",
        "buscar": "Crecimiento sostenido durante el ataque: las conexiones consumen RAM.",
    },
    {
        "cmd": "journalctl -u sistema-dos --since 20:10 | tail -n 6",
        "titulo": "Bitácora del detector",
        "que_hace": "Muestra los eventos que el propio sistema registró desde las 20:10.",
        "buscar": "Pasa de INFO a WARN y CRIT, y luego aparece la política de umbral activada.",
    },
    {
        "cmd": "alerta",
        "titulo": "Alerta activa",
        "que_hace": "Muestra la alerta crítica del minuto, si existe.",
        "buscar": "Un recuadro de alerta solo aparece cuando la carga supera el umbral crítico.",
    },
    {
        "cmd": "sistema-dos estado",
        "titulo": "Veredicto del detector",
        "que_hace": "Calcula el semáforo de riesgo sobre los últimos tres minutos y da una recomendación.",
        "buscar": "El estado CRÍTICO y la recomendación indican si conviene activar la mitigación.",
    },
    {
        "cmd": "uptime",
        "titulo": "Carga del servidor",
        "que_hace": "Muestra cuánto lleva encendido el servidor y su carga promedio.",
        "buscar": "Una carga que sube de golpe junto con el tráfico indica saturación.",
    },
    {
        "cmd": "ss -s",
        "titulo": "Resumen de sockets TCP",
        "que_hace": "Cuenta las conexiones TCP por estado: establecidas y semiabiertas.",
        "buscar": "Muchas conexiones en synrecv sin pasar a estab delatan un SYN flood.",
    },
    {
        "cmd": "ss -tan state syn-recv | head -n 12",
        "titulo": "Conexiones semiabiertas",
        "que_hace": "Lista las conexiones que recibieron SYN y están esperando el ACK final.",
        "buscar": "Muchas filas con la misma IP de origen y puertos distintos.",
    },
    {
        "cmd": "ss -tan state syn-recv | wc -l",
        "titulo": "Contar semiabiertas",
        "que_hace": "Cuenta cuántas conexiones semiabiertas hay en este momento.",
        "buscar": "Un número que crece minuto a minuto durante el ataque.",
    },
    {
        "cmd": "netstat -ant | grep SYN_RECV | wc -l",
        "titulo": "Mismo conteo con netstat",
        "que_hace": "Igual que el anterior, con netstat y filtrando el estado con grep.",
        "buscar": "Debe dar un número parecido al de ss.",
    },
    {
        "cmd": "iptables -L -n -v",
        "titulo": "Contadores del firewall",
        "que_hace": "Muestra cuántos paquetes y bytes ha dejado pasar o descartado cada regla.",
        "buscar": "La regla RATE-LIMIT con DROP solo suma paquetes después de la mitigación.",
    },
    {
        "cmd": "tail -n 8 /var/log/sistema_dos/flujos.log",
        "titulo": "Últimos eventos del log",
        "que_hace": "Muestra las últimas líneas del registro de flujos del servidor.",
        "buscar": "Marcas flags=SYN repetidas desde un mismo origen.",
    },
    {
        "cmd": "grep -c SYN /var/log/sistema_dos/flujos.log",
        "titulo": "Eventos SYN en el log",
        "que_hace": "Cuenta las líneas del log que contienen la marca SYN.",
        "buscar": "Compara este número con el total de eventos.",
    },
    {
        "cmd": "tail -n 300 /var/log/sistema_dos/flujos.log | grep SYN | sort | uniq -c | sort -rn | head -n 5",
        "titulo": "Origenes más ruidosos",
        "que_hace": "Cuenta eventos SYN por línea y ordena de mayor a menor.",
        "buscar": "Las primeras líneas son los orígenes con más eventos SYN.",
    },
]

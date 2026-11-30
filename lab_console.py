"""
lab_console.py
==============
Consola simulada de SOLO LECTURA para el modo laboratorio.

Opera sobre los registros sintéticos de scenario.py. No ejecuta comandos
del sistema operativo, no genera tráfico y no contiene herramientas de
ataque: sirve para que el equipo técnico consulte la evidencia que dejó
el ataque, igual que haría con los logs de un servidor real.

Cada comando devuelve texto. Los errores también son texto, nunca
excepciones, para que la consola no se caiga con una entrada inesperada.
"""

from __future__ import annotations

import shlex

import pandas as pd

import mitigation
import scenario
import lab_linux
import soc_view

HELP = """Comandos disponibles (solo lectura):
  ayuda                              muestra esta lista
  indicadores HH:MM                  indicadores del SOC en ese minuto
  ver-flujos HH:MM [--origen IP]     flujos del minuto, opcionalmente de un origen
  top-origenes HH:MM                 orígenes con más volumen en la ventana de 3 min
  umbral                             curva de mitigación y umbral recomendado
  resumen HH:MM                      veredicto del ataque en ese minuto
  buscar IP                          en qué minutos apareció un origen y cómo se comportó
  timeline [HH:MM HH:MM]             carga bruta, efectiva y atacantes por minuto
  reloj HH:MM                        fija el minuto para los comandos de Linux
  ss -s | ss -tan state syn-recv     sockets TCP, resumen y por estado
  netstat -ant                       igual que ss, formato antiguo
  iptables -L -n -v                  contadores de la regla de limitación
  tail -n N | grep [-i] PATRON       log del servidor simulado
  uptime | wc -l | head | sort | uniq -c   tuberías sobre cualquier salida
  historial                          comandos ejecutados en esta sesión
  limpiar                            borra la pantalla de la consola"""


class LabConsole:
    def __init__(self, mitigated: pd.DataFrame, threshold: float):
        self.sim = mitigated
        self.threshold = threshold
        self.mitigating_from = scenario.PHASE_SPECS[3][0]  # minuto de "Mitigación activa"
        self.history: list[str] = []
        self.clock = pd.Timestamp("2026-11-27 20:25:00")  # minuto que usan los comandos Linux

    # --- utilidades -------------------------------------------------------
    def _minute(self, token: str) -> pd.Timestamp | str:
        try:
            hh, mm = token.split(":")
            minute = pd.Timestamp(scenario.BASE_TIME.date().isoformat() + f" {int(hh):02d}:{int(mm):02d}:00")
        except (ValueError, AttributeError):
            return f"Minuto no válido: '{token}'. Usa HH:MM, por ejemplo 20:25."
        lo = scenario.BASE_TIME
        hi = scenario.BASE_TIME + pd.Timedelta(minutes=scenario.TOTAL_MINUTES - 1)
        if not lo <= minute <= hi:
            return f"El minuto {token} está fuera del escenario ({lo:%H:%M} a {hi:%H:%M})."
        return minute

    def _is_mitigating(self, minute: pd.Timestamp) -> bool:
        return (minute - scenario.BASE_TIME) >= pd.Timedelta(minutes=self.mitigating_from)

    # --- comandos ---------------------------------------------------------
    def execute(self, line: str) -> str:
        line = line.strip()
        if not line:
            return ""
        self.history.append(line)
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            return f"Error de sintaxis: {exc}"
        cmd, args = parts[0].lower(), parts[1:]

        if cmd == "ayuda":
            return HELP
        if cmd == "historial":
            return "\n".join(f"{i + 1:>3}  {c}" for i, c in enumerate(self.history))
        if cmd == "limpiar":
            return "__CLEAR__"
        if cmd == "umbral":
            return self._umbral()
        if cmd == "reloj":
            if not args:
                return f"Minuto actual: {self.clock:%H:%M}"
            minute = self._minute(args[0])
            if isinstance(minute, str):
                return minute
            self.clock = minute
            return f"Minuto fijado en {minute:%H:%M}"
        if cmd in lab_linux.LINUX_CMDS:
            return lab_linux.run(self, line)
        if cmd == "buscar":
            if not args:
                return "Falta la IP. Ejemplo: buscar 203.0.113.20"
            return self._buscar(args[0])
        if cmd == "timeline":
            return self._timeline(args)
        if cmd == "resumen":
            if not args:
                return "Falta el minuto. Ejemplo: resumen 20:25"
            minute = self._minute(args[0])
            if isinstance(minute, str):
                return minute
            return self._resumen(minute, self._is_mitigating(minute))
        if cmd in ("indicadores", "top-origenes", "ver-flujos"):
            if not args:
                return f"Falta el minuto. Ejemplo: {cmd} 20:25"
            minute = self._minute(args[0])
            if isinstance(minute, str):
                return minute
            mitigating = self._is_mitigating(minute)
            if cmd == "indicadores":
                return self._indicadores(minute, mitigating)
            if cmd == "top-origenes":
                return self._top(minute)
            origin = None
            if len(args) >= 3 and args[1] == "--origen":
                origin = args[2]
            return self._flujos(minute, mitigating, origin)
        return f"Comando desconocido: '{cmd}'. Escribe 'ayuda'."

    def _indicadores(self, minute: pd.Timestamp, mitigating: bool) -> str:
        table = soc_view.indicators(self.sim, minute, self.threshold, mitigating)
        if table.empty:
            return "Sin datos en la ventana de este minuto."
        return table.to_string(index=False)

    def _top(self, minute: pd.Timestamp) -> str:
        table = soc_view.top_sources(self.sim, minute)
        if table.empty:
            return "Sin orígenes en la ventana de este minuto."
        return table.to_string(index=False)

    def _flujos(self, minute: pd.Timestamp, mitigating: bool, origin: str | None) -> str:
        rows = self.sim[self.sim["timestamp"].dt.floor("min") == minute]
        if origin:
            rows = rows[rows["source_ip"] == origin]
            if rows.empty:
                return f"Sin flujos del origen {origin} en {minute:%H:%M}."
        if rows.empty:
            return "Sin flujos registrados en este minuto."
        subset = rows.sort_values("packets_per_second", ascending=False).head(20)
        # Filtrar por el mismo log que muestra el panel, para que coincidan.
        return soc_view.flow_log(subset, minute, self.threshold, mitigating, n=len(subset))

    def _resumen(self, minute: pd.Timestamp, mitigating: bool) -> str:
        win = soc_view._window(self.sim, minute)
        if win.empty:
            return "Sin datos en la ventana de este minuto."
        n_src = int(win["source_ip"].nunique())
        per = soc_view.top_sources(self.sim, minute, n=n_src)
        suspicious = per[per["comportamiento"] == "SYN sin completar"]
        pps = float(win.groupby(win["timestamp"].dt.floor("min"))["packets_per_second"].sum().mean())
        lines = [f"Ventana de 3 minutos hasta {minute:%H:%M}", f"Orígenes activos: {n_src}",
                 f"Paquetes/s agregados (media): {pps:,.0f}"]
        if pps > soc_view.THRESHOLDS["pps_total"] and len(suspicious):
            lines.append(f"Veredicto: ataque probable. {len(suspicious)} origen(es) con SYN sin completar.")
            lines.append("Orígenes sospechosos: " + ", ".join(suspicious["origen"].tolist()[:5]))
        elif pps > soc_view.THRESHOLDS["pps_total"]:
            lines.append("Veredicto: volumen alto sin patrón SYN. Revisar si es demanda legítima.")
        else:
            lines.append("Veredicto: sin anomalía de volumen.")
        if mitigating:
            lines.append(f"Política de umbral activa: {self.threshold:,.0f} pps por flujo.")
        return "\n".join(lines)

    def _buscar(self, ip: str) -> str:
        rows = self.sim[self.sim["source_ip"] == ip]
        if rows.empty:
            return f"El origen {ip} no aparece en la simulación."
        mins = rows["timestamp"].dt.floor("min")
        behavior = soc_view.classify_source(rows)
        return "\n".join([
            f"Origen {ip}",
            f"Primera aparición: {mins.min():%H:%M}   Última: {mins.max():%H:%M}",
            f"Minutos activos: {mins.nunique()}   Flujos: {len(rows)}",
            f"Comportamiento: {behavior}",
            f"Paquetes/s máximo: {rows['packets_per_second'].max():,.0f}",
        ])

    def _timeline(self, args: list[str]) -> str:
        lo, hi = scenario.BASE_TIME, scenario.BASE_TIME + pd.Timedelta(minutes=scenario.TOTAL_MINUTES - 1)
        if len(args) >= 2:
            a, b = self._minute(args[0]), self._minute(args[1])
            if isinstance(a, str):
                return a
            if isinstance(b, str):
                return b
            lo, hi = a, b
        tl = scenario.build_timeline(self.sim)
        tl = tl[(tl["timestamp"] >= lo) & (tl["timestamp"] <= hi)]
        out = ["minuto  carga_bruta  carga_efectiva  atacantes  fase"]
        for _, r in tl.iterrows():
            out.append(f"{r['timestamp']:%H:%M}  {r['carga_bruta']:>12,.0f}  {r['carga_efectiva']:>14,.0f}  {r['n_atacantes']:>9}  {r['phase']}")
        return "\n".join(out)

    def _umbral(self) -> str:
        attack = self.sim[self.sim["phase"] == "Ataque DoS"]
        if attack.empty or attack["label"].nunique() < 2:
            return "No hay suficientes datos de ataque para calcular la curva."
        res = mitigation.simulate_threshold_curve(attack)
        return (
            f"Umbral recomendado: {res.recommended_threshold:,.0f} pps por flujo\n"
            f"Umbral activo en la simulación: {self.threshold:,.0f} pps por flujo\n"
            "La curva minimiza (100 - % de ataque bloqueado) + % de tráfico legítimo bloqueado."
        )

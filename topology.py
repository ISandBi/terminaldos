"""
topology.py
===========
Topología de un sitio de venta de boletos ficticio ("TicketFlow Demo")
dibujada como SVG con dispositivos de estilo plano similar al de Cisco
Packet Tracer. Los íconos son dibujos propios (no son los íconos oficiales
de Cisco). Las etiquetas de hostname e IP coinciden con la configuración de
docs/README de sistema_dos (R-EDGE, SW-CORE, SRV-WEB, PC-IDS, etc.).

Dos modos, activados desde la app con dos botones:

- "externa": lo que ve alguien desde afuera (botnet, clientes, borde público
  y servidor web).
- "interna": todo lo que ve el equipo de seguridad: router/firewall de borde,
  switch con SPAN, PC-IDS con sistema_dos, base de datos y SOC.

Todo es documental: no se conecta a ninguna red ni genera tráfico.
"""

from __future__ import annotations

from html import escape

WIDTH = 1000
HEIGHT = 560

# Fondo claro tipo "workspace" de Packet Tracer.
WORKSPACE_BG = "#eef2f7"
WORKSPACE_GRID = "#d5dde8"
LABEL_INK = "#0f172a"
LABEL_NOTE = "#334155"

STATUS_COLORS = {
    "normal": "#64748b",
    "atacando": "#dc2626",
    "bajo_carga": "#ea580c",
    "bloqueando": "#16a34a",
    "alerta": "#d97706",
    "detectando": "#0284c7",
}

# clave: (x, y, hostname, dispositivo, nota, grupo)
# grupo: "ext" = solo vista externa, "int" = solo vista interna, "both" = ambas.
NODES: dict[str, tuple[int, int, str, str, str, str]] = {
    "bots": (110, 120, "Botnet", "pc_red", "Orígenes de ataque", "ext"),
    "usuarios": (110, 330, "Clientes", "laptop", "Compradores", "ext"),
    "cdn": (330, 225, "R-EDGE", "firewall", "Gi0/1 · 203.0.113.1", "both"),
    "balanceador": (520, 225, "LB-01", "switch", "Balanceo de carga", "both"),
    "servidores": (710, 225, "SRV-WEB", "server", "192.168.10.10 · 443", "both"),
    "bd": (880, 225, "SRV-DB", "server", "Sin acceso directo", "int"),
    "span": (520, 420, "SW-CORE", "switch", "Fa0/1 → SPAN → Fa0/3", "int"),
    "sistema": (710, 420, "PC-IDS", "pc", "192.168.99.10 · sistema_dos", "int"),
    "soc": (880, 420, "SOC-PC", "pc_soc", "Dashboard de monitoreo", "int"),
}

# (origen, destino, tipo) -- tipo: "normal", "ataque", "monitoreo", "mitigacion"
EDGES: list[tuple[str, str, str]] = [
    ("usuarios", "cdn", "normal"),
    ("bots", "cdn", "ataque"),
    ("cdn", "balanceador", "normal"),
    ("balanceador", "servidores", "normal"),
    ("servidores", "bd", "normal"),
    ("balanceador", "span", "monitoreo"),
    ("span", "sistema", "monitoreo"),
    ("sistema", "soc", "monitoreo"),
    ("sistema", "cdn", "mitigacion"),
]

EDGE_STYLE = {
    "normal": ("#64748b", 3, ""),
    "ataque": ("#dc2626", 5, ""),
    "monitoreo": ("#0284c7", 3, "10 8"),
    "mitigacion": ("#16a34a", 4, "14 8"),
}

MODES = ("externa", "interna")


def _device(kind: str, x: float, y: float, size: float = 84) -> str:
    """Dispositivos en estilo plano, dibujados en una rejilla de 80x80 y
    escalados al tamaño pedido, centrados en (x, y)."""
    shapes = {
        "firewall": (
            '<rect x="8" y="26" width="64" height="34" rx="3" fill="#b91c1c" stroke="#7f1d1d" stroke-width="2"/>'
            '<path d="M8 36 H72 M8 46 H72 M24 26 V36 M46 26 V36 M14 36 V46 M36 36 V46 M58 36 V46 M24 46 V60 M46 46 V60"'
            ' stroke="#fca5a5" stroke-width="1.6" fill="none"/>'
        ),
        "switch": (
            '<rect x="6" y="30" width="68" height="24" rx="4" fill="#475569" stroke="#1e293b" stroke-width="2"/>'
            '<circle cx="16" cy="37" r="2.4" fill="#4ade80"/><circle cx="24" cy="37" r="2.4" fill="#4ade80"/>'
            + "".join(f'<rect x="{30 + i * 7}" y="34" width="5" height="8" fill="#0f172a"/>' for i in range(6))
        ),
        "router": (
            '<rect x="8" y="28" width="64" height="30" rx="6" fill="#2563eb" stroke="#1e3a8a" stroke-width="2"/>'
            '<circle cx="18" cy="40" r="2.6" fill="#4ade80"/><circle cx="26" cy="40" r="2.6" fill="#facc15"/>'
            '<rect x="40" y="36" width="24" height="8" rx="1" fill="#0f172a"/>'
        ),
        "server": (
            '<rect x="20" y="6" width="40" height="68" rx="4" fill="#64748b" stroke="#334155" stroke-width="2"/>'
            '<rect x="26" y="14" width="28" height="8" rx="1" fill="#1e293b"/>'
            '<rect x="26" y="30" width="28" height="8" rx="1" fill="#1e293b"/>'
            '<rect x="26" y="46" width="28" height="8" rx="1" fill="#1e293b"/>'
            '<circle cx="50" cy="18" r="1.8" fill="#4ade80"/><circle cx="50" cy="34" r="1.8" fill="#4ade80"/>'
            '<circle cx="50" cy="50" r="1.8" fill="#facc15"/>'
        ),
        "pc": (
            '<rect x="12" y="10" width="56" height="40" rx="3" fill="#334155" stroke="#0f172a" stroke-width="2"/>'
            '<rect x="16" y="14" width="48" height="32" fill="#7dd3fc"/>'
            '<rect x="34" y="50" width="12" height="8" fill="#475569"/>'
            '<rect x="24" y="58" width="32" height="6" rx="2" fill="#475569"/>'
        ),
        "pc_soc": (
            '<rect x="12" y="10" width="56" height="40" rx="3" fill="#334155" stroke="#0f172a" stroke-width="2"/>'
            '<rect x="16" y="14" width="48" height="32" fill="#052e16"/>'
            '<path d="M20 38 L28 30 L34 34 L44 22 L54 28 L60 20" stroke="#4ade80" stroke-width="2.4" fill="none"/>'
            '<rect x="34" y="50" width="12" height="8" fill="#475569"/>'
            '<rect x="24" y="58" width="32" height="6" rx="2" fill="#475569"/>'
        ),
        "laptop": (
            '<rect x="16" y="14" width="48" height="34" rx="3" fill="#334155" stroke="#0f172a" stroke-width="2"/>'
            '<rect x="20" y="18" width="40" height="26" fill="#7dd3fc"/>'
            '<path d="M6 54 H74 L70 60 H10 Z" fill="#64748b" stroke="#334155" stroke-width="1.5"/>'
        ),
        "pc_red": (
            "".join(
                f'<rect x="{x}" y="{y}" width="30" height="22" rx="2" fill="#7f1d1d" stroke="#450a0a" stroke-width="1.5"/>'
                f'<rect x="{x + 3}" y="{y + 3}" width="24" height="14" fill="#f87171"/>'
                for x, y in ((4, 6), (46, 6), (25, 46))
            )
        ),
    }
    scale = size / 80
    tx = x - size / 2
    ty = y - size / 2
    return f'<g transform="translate({tx:.1f},{ty:.1f}) scale({scale:.4f})">{shapes[kind]}</g>'


def _visible(key: str, mode: str) -> bool:
    group = NODES[key][5]
    if mode == "externa":
        return group in ("ext", "both")
    return group in ("int", "both")


def scene_svg(
    mode: str,
    status: dict[str, str] | None = None,
    notes: dict[str, str] | None = None,
    show_attack: bool = False,
    show_mitigation: bool = False,
) -> str:
    """SVG completo de la escena. `status` pone un anillo de color por
    dispositivo (claves de STATUS_COLORS); `notes` reemplaza la nota de cada
    dispositivo; `show_attack` y `show_mitigation` encienden esas líneas."""
    if mode not in MODES:
        raise ValueError(f"modo desconocido: {mode}")
    status = status or {}
    notes = notes or {}

    parts: list[str] = [
        f'<svg viewBox="0 0 {WIDTH} {HEIGHT}" xmlns="http://www.w3.org/2000/svg" '
        f'role="img" aria-label="Topología en vista {escape(mode)}" '
        f'style="width:100%;height:auto;font-family:Inter,Segoe UI,Arial,sans-serif;border-radius:10px;">',
        f'<defs><pattern id="ptgrid" width="40" height="40" patternUnits="userSpaceOnUse">'
        f'<path d="M40 0 L0 0 0 40" fill="none" stroke="{WORKSPACE_GRID}" stroke-width="1"/></pattern></defs>',
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="{WORKSPACE_BG}"/>',
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="url(#ptgrid)"/>',
    ]

    for src, dst, kind in EDGES:
        if not (_visible(src, mode) and _visible(dst, mode)):
            continue
        if kind == "ataque" and not show_attack:
            continue
        if kind == "mitigacion" and not show_mitigation:
            continue
        color, width, dash = EDGE_STYLE[kind]
        x1, y1 = NODES[src][0], NODES[src][1]
        x2, y2 = NODES[dst][0], NODES[dst][1]
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
            f'stroke-width="{width}"{dash_attr} stroke-linecap="round"/>'
        )

    for key, (x, y, hostname, device, default_note, _group) in NODES.items():
        if not _visible(key, mode):
            continue
        color = STATUS_COLORS.get(status.get(key, "normal"), STATUS_COLORS["normal"])
        parts.append(f'<circle cx="{x}" cy="{y}" r="60" fill="#ffffff" stroke="{color}" stroke-width="5"/>')
        parts.append(_device(device, x, y))
        parts.append(
            f'<text x="{x}" y="{y + 88}" text-anchor="middle" font-size="24" '
            f'font-weight="700" fill="{LABEL_INK}">{escape(hostname)}</text>'
        )
        note = notes.get(key, default_note)
        parts.append(
            f'<text x="{x}" y="{y + 114}" text-anchor="middle" font-size="18" '
            f'fill="{LABEL_NOTE}">{escape(note)}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


# Qué busca un analista defensivo en cada fase (vista interna).
DEFENDER_VIEW = {
    "Preventa": {
        "observa": "Tráfico uniforme, pocas conexiones en SYN-RECV.",
        "herramientas": "Wireshark / tcpdump en el puerto SPAN para la línea base; ss -s en SRV-WEB.",
    },
    "Apertura de venta": {
        "observa": "Pico de visitantes con muchos orígenes distintos; la mayoría completa el handshake.",
        "herramientas": "Estadísticas del LB-01 y relación SYN/ACK en la captura del SPAN.",
    },
    "Ataque DoS": {
        "observa": "SYN-RECV crece sin parar, pocos orígenes con muchos paquetes, la mayoría sin ACK.",
        "herramientas": "Suricata/Snort con regla de umbral de SYN, ss -ant | grep SYN-RECV en SRV-WEB, logs del borde.",
    },
    "Mitigación activa": {
        "observa": "La carga efectiva baja; revisar que los orígenes bloqueados sean realmente bots.",
        "herramientas": "Contadores de la ACL en R-EDGE y lista de orígenes bloqueados contrastada con logs de compradores.",
    },
    "Recuperación": {
        "observa": "SYN-RECV vuelve a la línea base; los tiempos de respuesta se normalizan.",
        "herramientas": "Comparar contra la línea base de Preventa y retirar reglas temporales.",
    },
}

ANALYST_STEPS = [
    "Confirmar el síntoma: los tiempos de respuesta suben y LB-01 reporta más conexiones abiertas de lo normal.",
    "Ver la captura del SPAN y medir la proporción de SYN sin ACK y cuántos orígenes concentran el volumen.",
    "Cruzar los orígenes sospechosos con los logs de SRV-WEB: si no completan ninguna sesión, son candidatos.",
    "Aplicar una mitigación reversible (umbral o lista temporal en R-EDGE) y medir el efecto en la carga efectiva.",
    "Revisar falsos positivos con compradores reales antes de dejar la regla de forma permanente.",
    "Documentar el incidente: hora de inicio, de detección, de mitigación y de cierre.",
]

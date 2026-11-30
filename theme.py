"""
theme.py
========
Identidad visual del sistema: tema claro de software de escritorio para
seguridad informática. Sin emojis, sin tarjetas redondeadas ni sombras de
página web: barra superior de aplicación, barra de estado, paneles planos
con encabezado y gráficas con un estilo común.

Todo el color sale de las constantes de aquí, para que la app, las gráficas
de Plotly y las tarjetas de estado usen la misma paleta.
"""

from __future__ import annotations

import html

import plotly.graph_objects as go
import streamlit as st

# Paleta (tema claro)
BG = "#f2f4f7"        # fondo de la aplicación
SURFACE = "#ffffff"   # paneles
SIDEBAR = "#e9edf3"   # navegación lateral
BORDER = "#cfd6e0"    # bordes de paneles
GRID = "#e3e8ef"      # líneas suaves dentro de paneles
INK = "#18212f"       # texto principal
MUTED = "#5a6676"     # texto secundario
NAVY = "#1b2a41"      # barra superior
ACCENT = "#1f4e79"    # acento principal (azul acero)

OK = "#2e7d32"        # normal / baja
WARN = "#b26a00"      # elevado / alta
CRIT = "#b3261e"      # crítico
MID = "#8a6d00"       # media
INFO = "#1f6f8b"      # informativo

PALETTE = [ACCENT, WARN, CRIT, OK, "#6b7785", INFO]
SEVERITY_COLORS = {"Baja": OK, "Media": MID, "Alta": WARN, "Crítica": CRIT}

FONT_STACK = "'Segoe UI', 'Helvetica Neue', Arial, sans-serif"
MONO_STACK = "Consolas, 'Courier New', monospace"

CSS = f"""
<style>
:root {{
  --bg: {BG}; --surface: {SURFACE}; --border: {BORDER}; --ink: {INK};
  --muted: {MUTED}; --accent: {ACCENT}; --navy: {NAVY};
}}
html, body, [class*="css"] {{ font-family: {FONT_STACK}; color: {INK}; font-size: 15px; }}
.stApp {{ background: {BG}; }}
#MainMenu, footer, [data-testid="stDecoration"] {{ display: none !important; }}
header[data-testid="stHeader"] {{ background: transparent; height: 2.4rem; }}
.block-container {{ padding: 0 1.1rem 1.4rem 1.1rem; max-width: 100%; }}

h1 {{ font-size: 1.35rem !important; font-weight: 600 !important; color: {INK}; margin: 0.2rem 0 0.2rem 0 !important; }}
h2 {{ font-size: 1.05rem !important; font-weight: 600 !important; color: {INK}; margin: 0 0 0.4rem 0 !important; }}
h3 {{ font-size: 0.95rem !important; font-weight: 600 !important; color: {INK}; }}
.stCaption, [data-testid="stCaptionContainer"] {{ color: {MUTED} !important; font-size: 0.85rem !important; }}

/* Navegación lateral */
[data-testid="stSidebar"] {{ background: {SIDEBAR}; border-right: 1px solid {BORDER}; }}
[data-testid="stSidebar"] h2 {{ font-size: 0.78rem !important; text-transform: uppercase; letter-spacing: 0.07em; color: {MUTED} !important; margin-top: 0.6rem !important; }}

/* Barra superior de aplicación */
.appbar {{
  background: {NAVY}; color: #ffffff; margin: 0 -1.1rem 10px -1.1rem; padding: 9px 16px;
  display: flex; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 2px solid {ACCENT};
}}
.appbar .brand {{ font-weight: 700; letter-spacing: 0.03em; font-size: 0.98rem; }}
.appbar .brand small {{ font-weight: 400; opacity: 0.75; margin-left: 10px; font-size: 0.82rem; }}
.appbar .meta {{ font-size: 0.82rem; opacity: 0.85; white-space: nowrap; }}

/* Barra de estado */
.statusbar {{ display: flex; flex-wrap: wrap; background: {SURFACE}; border: 1px solid {BORDER}; margin-bottom: 10px; }}
.statusbar > div {{ padding: 6px 14px; border-right: 1px solid {GRID}; font-size: 0.82rem; color: {MUTED}; }}
.statusbar > div:last-child {{ border-right: none; margin-left: auto; }}
.statusbar b {{ color: {INK}; font-weight: 600; margin-left: 6px; }}

/* Franja de riesgo */
.riskstrip {{
  display: flex; align-items: center; gap: 14px; background: {SURFACE};
  border: 1px solid {BORDER}; border-left: 6px solid var(--tone); padding: 9px 14px; margin-bottom: 10px;
}}
.riskstrip .lvl {{ font-weight: 700; font-size: 1.02rem; color: var(--tone); white-space: nowrap; }}
.riskstrip .txt {{ color: {INK}; font-size: 0.9rem; }}
.riskstrip .txt span {{ color: {MUTED}; }}

/* Paneles planos */
div[data-testid="stVerticalBlockBorderWrapper"] {{
  background: {SURFACE}; border: 1px solid {BORDER} !important; border-radius: 2px !important; box-shadow: none !important;
}}
.ptitle {{
  font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.07em; color: {MUTED}; font-weight: 600;
  border-bottom: 1px solid {GRID}; padding-bottom: 5px; margin-bottom: 8px;
}}

/* Indicadores */
.tile {{ background: {SURFACE}; border: 1px solid {BORDER}; border-top: 3px solid var(--tone, {ACCENT}); padding: 9px 12px; height: 100%; }}
.tile .l {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: {MUTED}; font-weight: 600; }}
.tile .v {{ font-size: 1.55rem; font-weight: 600; color: {INK}; line-height: 1.2; margin-top: 2px; }}
.tile .s {{ font-size: 0.8rem; color: {MUTED}; margin-top: 2px; }}

.pill {{ display: inline-block; padding: 1px 7px; font-size: 0.75rem; font-weight: 600; border: 1px solid var(--tone); color: var(--tone); }}

/* Pestañas y botones */
.stTabs [data-baseweb="tab-list"] {{ border-bottom: 1px solid {BORDER}; gap: 2px; }}
.stTabs [data-baseweb="tab"] {{ font-size: 0.88rem; padding: 6px 12px; color: {MUTED}; }}
.stTabs [aria-selected="true"] {{ color: {ACCENT} !important; font-weight: 600; }}
.stTabs [data-baseweb="tab-highlight"] {{ background: {ACCENT} !important; }}
.stButton > button, .stDownloadButton > button {{ border-radius: 2px; font-size: 0.88rem; border-color: {BORDER}; }}
.stButton > button[kind="primary"] {{ background: {ACCENT}; border-color: {ACCENT}; }}

/* Filtro estilo Wireshark */
.filterbar [data-testid="stTextInput"] input {{ font-family: {MONO_STACK}; font-size: 0.9rem; border-radius: 2px; }}
.wsmono, .wsmono * {{ font-family: {MONO_STACK} !important; }}
/* Ajustes de contraste y forma: tema claro forzado, sin esquinas redondeadas */
header[data-testid="stHeader"] {{ background: {BG} !important; }}
[data-testid="stToolbar"], [data-testid="stStatusWidget"], [data-testid="stDecoration"] {{ display: none !important; }}
.stApp, .stApp p, .stApp li, .stApp span, .stApp label, .stApp h1, .stApp h2, .stApp h3,
[data-testid="stWidgetLabel"], [data-testid="stWidgetLabel"] p, [data-testid="stMarkdownContainer"] {{ color: {INK}; }}
.stApp [data-testid="stCaptionContainer"], .stApp [data-testid="stCaptionContainer"] p {{ color: {MUTED} !important; }}
[data-testid="stSidebar"] * {{ color: {INK}; }}
[data-testid="stSidebar"] [data-baseweb="radio"] div {{ border-color: {ACCENT}; }}
input, textarea, [data-baseweb="input"], [data-baseweb="select"] > div, [data-baseweb="select"] div {{
  background: {SURFACE} !important; color: {INK} !important; border-color: {BORDER} !important;
}}
[data-testid="stDataFrame"], [data-testid="stDataFrame"] * {{ color: {INK}; }}
[data-testid="stDataFrame"] {{ border: 1px solid {BORDER}; }}
[data-testid="stCodeBlock"], pre, code {{ background: #f6f8fa !important; color: {INK} !important; }}
[data-testid="stAlert"] {{ color: {INK}; border-radius: 0 !important; border: 1px solid {BORDER}; }}
[data-testid="stAlert"] p {{ color: {INK} !important; }}
[data-testid="stExpander"] {{ border-radius: 0 !important; }}
[data-testid="stMetricValue"], [data-testid="stMetricLabel"] {{ color: {INK} !important; }}
[data-testid="stTabs"] button p {{ color: {MUTED}; }}
[data-testid="stTabs"] button[aria-selected="true"] p {{ color: {ACCENT}; }}
/* Sin esquinas redondeadas en controles */
button, input, textarea, [data-baseweb], [data-testid="stDataFrame"], [data-testid="stCodeBlock"],
[data-testid="stFileUploaderDropzone"], [data-testid="stAlert"], [data-testid="stNotification"],
div[data-testid="stVerticalBlockBorderWrapper"], [data-testid="stImage"] img, iframe {{ border-radius: 0 !important; }}
.stSlider [role="slider"] {{ border-radius: 0 !important; }}
.stSlider [data-baseweb="slider"] > div > div {{ border-radius: 0 !important; }}
</style>
"""


def inject() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def appbar(section: str, source: str, clock: str = "") -> None:
    right = f"Fuente: {html.escape(source)}" + (f" · {html.escape(clock)}" if clock else "")
    st.markdown(
        f'<div class="appbar"><div class="brand">Sistema DOS'
        f'<small>{html.escape(section)}</small></div>'
        f'<div class="meta">{right}</div></div>',
        unsafe_allow_html=True,
    )


def statusbar(items: list[tuple[str, str]], trailing: str = "") -> None:
    cells = "".join(f"<div>{html.escape(k)}<b>{html.escape(v)}</b></div>" for k, v in items)
    tail = f"<div>{html.escape(trailing)}</div>" if trailing else ""
    st.markdown(f'<div class="statusbar">{cells}{tail}</div>', unsafe_allow_html=True)


def riskstrip(level: str, color: str, summary: str, context: str = "") -> None:
    st.markdown(
        f'<div class="riskstrip" style="--tone:{color};">'
        f'<div class="lvl">Nivel de riesgo: {html.escape(level)}</div>'
        f'<div class="txt">{html.escape(summary)} <span>{html.escape(context)}</span></div></div>',
        unsafe_allow_html=True,
    )


def tile(label: str, value: str, sub: str = "", tone: str = ACCENT) -> str:
    """Indicador plano. Devuelve HTML para usar con st.markdown(..., unsafe_allow_html=True)."""
    return (
        f'<div class="tile" style="--tone:{tone};">'
        f'<div class="l">{html.escape(label)}</div>'
        f'<div class="v">{html.escape(value)}</div>'
        f'<div class="s">{html.escape(sub)}</div></div>'
    )


def panel_title(text: str) -> str:
    return f'<div class="ptitle">{html.escape(text)}</div>'


def style_fig(fig: go.Figure, height: int = 320, legend: bool = True) -> go.Figure:
    """Estilo común para todas las gráficas: fondo blanco, rejilla suave, sin plantilla oscura."""
    fig.update_layout(
        template="plotly_white",
        paper_bgcolor=SURFACE,
        plot_bgcolor=SURFACE,
        font=dict(family=FONT_STACK, size=12, color=INK),
        colorway=PALETTE,
        height=height,
        margin=dict(l=10, r=10, t=40, b=10),
        showlegend=legend,
        legend=dict(orientation="h", yanchor="bottom", y=-0.25, font=dict(size=11)),
        title=dict(font=dict(size=13, color=INK), x=0, xanchor="left"),
    )
    fig.update_xaxes(gridcolor=GRID, linecolor=BORDER, zerolinecolor=GRID)
    fig.update_yaxes(gridcolor=GRID, linecolor=BORDER, zerolinecolor=GRID)
    return fig

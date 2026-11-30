"""
lab_terminal.py
===============
Puente entre el componente de terminal (xterm.js, en terminal_component/)
y el simulador del servidor (lab_console.LabConsole).

Flujo: el usuario escribe un comando en la terminal del navegador; el
componente envía la línea a Python; Python la ejecuta en el simulador y
devuelve la salida como `output`, con un número de secuencia `seq` para
que el componente sepa que hay salida nueva.
"""

from __future__ import annotations

import os

import streamlit.components.v1 as components

_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "terminal_component")
_component = components.declare_component("sos_terminal", path=_DIR)

TERM_KEY = "sos_terminal"


def terminal(seq: int, output: str, clear_seq: int) -> dict | None:
    """Renderiza la terminal. Devuelve {'cmd', 'id'} cuando el usuario presiona Enter."""
    return _component(seq=seq, output=output, clear_seq=clear_seq, default=None, key=TERM_KEY)

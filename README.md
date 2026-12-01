# sistema_dos

Prototipo académico de detección y clasificación de ataques DoS mediante
aprendizaje automático. Dos procesos independientes:

- **Dashboard Streamlit** (`app.py`): carga datos (sintéticos, CSV o
  PCAP/PCAPNG), los normaliza a nueve variables y entrena/evalúa dos
  modelos (XGBoost supervisado, Isolation Forest no supervisado). Todo
  se organiza en paneles tipo tarjeta que llenan el ancho de la pantalla.
  Tiene dos vistas, elegibles desde la barra lateral ("Vista"):
  - **SOC (analista)**: ocho pestañas (Resumen, Distribución, Modelos,
    Mitigación, Incidentes, Servicio API, Topología, Datos).
  - **Gerencia / Dirección**: una sola pantalla con un semáforo de
    riesgo (Normal/Elevado/Crítico), indicadores en lenguaje llano y
    descarga de un reporte ejecutivo en PDF.
  El semáforo (`risk.py`) usa un puntaje robusto (mediana + MAD, no
  media/desviación estándar) sobre PPS y bytes/s -- es una señal rápida
  de "algo se ve raro", no un reemplazo de los modelos entrenados.
  - **Mitigación** (`mitigation.py`): simula qué pasaría si se bloqueara
    todo origen que supere un umbral de paquetes/segundo -- calcula,
    para una rejilla de umbrales, cuánto ataque se frena y cuánto
    tráfico legítimo se vería afectado, y recomienda un punto de
    balance (cuando hay columna `label` para validarlo).
  - **Incidentes** (`incidents.py`): combina el semáforo, Isolation
    Forest y el clasificador (cuando ya se corrieron) en una bitácora
    con severidad Baja/Media/Alta/Crítica por votos entre señales, y
    genera un reporte ejecutivo en PDF (requiere `reportlab`).
  - **Explicabilidad** (`explain.py`): para una fila de prueba ya
    clasificada por XGBoost, muestra con SHAP (`TreeExplainer`) qué
    variables empujaron esa decisión y en qué dirección (requiere
    `shap`; si no está instalado, esa sección muestra un aviso en vez
    de fallar).
- **API de demostración** (`dosguard/service.py`): expone un endpoint
  ficticio de solo lectura con límite de solicitudes, para generar tráfico
  HTTP que la pestaña "Servicio API" del dashboard pueda analizar.

El dashboard analiza archivos y resultados; no bloquea nada automáticamente.

## Demostración aislada (carpeta `demo/`)

Además del dashboard, `demo/` contiene una demostración con Docker Compose que
corre en una red interna sin salida a internet:

- **Víctima:** un servidor nginx dentro de la red aislada.
- **Sensor:** observa el tráfico que llega a la víctima, calcula las métricas
  por origen en ventanas de un segundo y registra alertas en
  `demo/logs/alertas.log`. Solo observa; no bloquea.
- **Reproductor:** envía dentro de la red una captura PCAP ya grabada de un
  dataset público (por ejemplo, CIC-IDS2017). No genera tráfico nuevo.

La vista **Sensor en vivo** del dashboard lee ese registro de alertas. Las
instrucciones paso a paso para Windows están en `demo/README.md`.

## Ejecución local (Windows, PowerShell)

```powershell
cd sistema_dos
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

# Terminal 1
streamlit run app.py --server.address 127.0.0.1 --server.port 8501

# Terminal 2 (opcional, para la pestaña "Servicio API")
uvicorn dosguard.service:app --host 127.0.0.1 --port 8000
```

# OJOOOOOOOOO
# Levantar demo : docker compose up --build
# logs del sensor: docker compose logs -f sensor
# streamlit run app.py

Cada servidor corre en su propia terminal y se detiene con `Ctrl+C`.

## Ejecución local (Linux/macOS)

```bash
cd sistema_dos
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

streamlit run app.py --server.address 127.0.0.1 --server.port 8501
# en otra terminal:
uvicorn dosguard.service:app --host 127.0.0.1 --port 8000
```

## Pruebas

```bash
python -m unittest discover -s tests -v
python -m compileall -q .
```

## Estructura

```
sistema_dos/
  core.py              # esquema, alias de encabezados, datos sintéticos
  ingest.py            # carga de CSV y PCAP/PCAPNG
  models.py            # XGBoost + Isolation Forest
  risk.py              # semáforo de riesgo (umbral estadístico robusto)
  mitigation.py        # simulador de política de mitigación por umbral
  scenario.py          # escenario de venta de boletos con ataque DoS (sintético)
  topology.py          # topología SVG estilo Packet Tracer (vista externa / interna)
  soc_view.py          # indicadores, orígenes y log de flujos para el SOC
  lab_console.py       # consola de solo lectura del modo laboratorio (técnicos)
  incidents.py         # bitácora de incidentes + reporte ejecutivo PDF
  explain.py           # explicabilidad por evento (SHAP) para XGBoost
  app.py               # dashboard Streamlit (vistas SOC y Gerencia)
  dosguard/
    service.py          # API de demostración + limitador de tasa
  tests/
    test_pipeline.py    # pruebas del informe técnico + de los módulos nuevos
  data/                 # aquí se escribe http_events.csv (se crea solo)
  requirements.txt
```

## Limitaciones conocidas (ver el informe técnico para el detalle completo)

- Sin captura en vivo ni generación de tráfico de ataque.
- Sin bloqueo automático de IPs ni integración con firewall/IDS reales.
- El limitador de tasa vive en memoria de un solo proceso: no es
  protección perimetral contra DDoS.
- Las métricas del clasificador sobre datos sintéticos no deben citarse
  como evidencia de detección real; los perfiles son deliberadamente
  separables.

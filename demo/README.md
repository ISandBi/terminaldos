# Demostración aislada de sistema_dos (Windows + Docker Desktop)

Todo corre en tu equipo dentro de una red de Docker sin salida a internet.
No se genera tráfico de ataque: solo se reproducen capturas PCAP ya grabadas.

## Preparación (una sola vez)
1. Docker Desktop instalado y con el motor en ejecución (WSL2 activado).
2. Descarga una captura pequeña de un dataset público (por ejemplo, CICDDoS2019
   o CIC-IDS2017) y cópiala como `demo\capturas\demo.pcap`.
   Respeta la licencia y la cita del dataset.

## Ejecutar (PowerShell, desde la carpeta `demo`)
    docker compose up --build

En otra ventana de PowerShell, para ver las alertas en vivo:
    docker compose logs -f sensor

Para detener todo:
    docker compose down

Las alertas también quedan en `demo\logs\alertas.log`.

## Qué esperar
- El servidor víctima responde solo dentro de la red interna.
- El sensor escribe una línea por ventana cuando el nivel es Elevado o Crítico.
- El reproductor se ajusta con las variables `MAX_PACKETS` y `SPEED` del archivo
  `docker-compose.yml`.

## Limitaciones honestas
- El detector compara orígenes dentro de cada ventana de un segundo. No tiene
  historial de línea base, así que todavía no es un sistema de producción.
- Este entorno no ejecuta bloqueos: el sensor solo observa y alerta.
- Probado únicamente en diseño; hay que correrlo en tu equipo para confirmarlo.

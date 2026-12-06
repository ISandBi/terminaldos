# Demostración aislada de sistema_dos (Windows + Docker Desktop)

Todo corre en tu equipo dentro de una red de Docker sin salida a internet.
No se genera tráfico de ataque: solo se reproducen capturas PCAP ya grabadas.

## Preparación (una sola vez)
1. Docker Desktop instalado y con el motor en ejecución (WSL2 activado).
2. Descarga una captura pequeña de un dataset público (por ejemplo, CICDDoS2019
   o CIC-IDS2017) y cópiala como `demo\capturas\demo.pcap`.
   Respeta la licencia y la cita del dataset.

## Ejecutar (PowerShell, desde la carpeta `demo`)
    docker compose down
    docker compose up --build

En otra ventana de PowerShell, para ver las alertas y el diagnóstico en vivo:
    docker compose logs -f sensor

Para detener todo:
    docker compose down

Las alertas también quedan en `demo\logs\alertas.log`.

## Cómo leer la salida del sensor

El sensor ahora escribe una línea **cada segundo**, haya o no tráfico, para que
un sensor silencioso sea visible de inmediato en lugar de parecer que "no pasa
nada":

- `[sensor] rp_filter desactivado en 3/3 rutas ...` o `[sensor] AVISO: rp_filter
  solo se pudo desactivar en N/3 rutas` — diagnóstico de arranque. Si no dice
  3/3, al servicio `sensor` le falta `cap_add: NET_ADMIN` o al servicio con el
  que comparte red (`victima`) le falta el sysctl `rp_filter=0` en
  `docker-compose.yml`; sin esto, el tráfico reproducido (que trae IP de
  origen ajena a la subred de Docker) puede descartarse como "spoofed".
- `[sensor] vN capturando en eth0, ...` — arranque. El número de versión (`vN`)
  debe coincidir con el de `demo/sensor/sensor.py`; si no coincide, el
  contenedor no se reconstruyó con el código más reciente.
- `[sensor] ... PRUEBA DE CONECTIVIDAD RECIBIDA` — el reproductor manda, antes
  de reproducir la captura, unos paquetes UDP de prueba con un socket normal
  (sin IP falsificada). Si esta línea aparece, la red Docker entre contenedores
  funciona y el sensor sí está capturando.
- `[sensor] ... sin paquetes IP útiles en los últimos N s` — cada 5 segundos
  sin tráfico TCP/UDP. Si la prueba de conectividad SÍ llegó pero esta línea
  sigue apareciendo durante la reproducción, el problema está en los paquetes
  reescritos (IP de origen falsificada), no en la red en sí.
- `[sensor] ... ventana: orígenes=N pps_max=X mediana=Y` — hay tráfico. Durante
  el ataque, `pps_max` debe subir muy por encima de la mediana.
- `HH:MM:SS ALERTA nivel=...` — el origen más activo de la ventana superó la
  regla de `demo/sensor/detector.py` (ver abajo).

Si nunca aparece ni la prueba de conectividad ni ninguna ventana con tráfico,
el problema es de red (firewall de Windows, antivirus, o el filtro de ruta
inversa del kernel) y no del detector. El `docker-compose.yml` ya desactiva el
filtro de ruta inversa (`rp_filter`) en el servicio `victima`, porque los
paquetes reproducidos llevan direcciones IP que no pertenecen a la subred de
Docker y, sin ese ajuste, el kernel los descarta por parecer falsificados.

## Regla de detección (`demo/sensor/detector.py`)

Un origen se marca como atípico si en su ventana de un segundo:
- supera 200 paquetes por segundo (mínimo absoluto), **y**
- supera diez veces la mediana de paquetes por segundo de esa ventana.

Es una regla simple y explicable para la demostración; no sustituye a los
modelos del dashboard (XGBoost, Isolation Forest), que sí usan las nueve
variables completas.

## Qué esperar
- El servidor víctima responde solo dentro de la red interna.
- El reproductor se ajusta con las variables `MAX_PACKETS`, `SPEED` y `MTU`
  del archivo `docker-compose.yml`. A `SPEED: "1"` el envío respeta el ritmo
  real de la captura.

## Limitaciones honestas
- El detector compara el origen más activo contra la mediana de la misma
  ventana de un segundo. No tiene historial de línea base, así que todavía no
  es un sistema de producción.
- Este entorno no ejecuta bloqueos: el sensor solo observa y alerta.
- No se pudo ejecutar esta demostración dentro de este entorno de trabajo (no
  hay Docker disponible aquí); los cambios se verificaron por lectura de
  código y pruebas unitarias de sus funciones puras, no de principio a fin.

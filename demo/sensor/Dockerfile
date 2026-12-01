FROM python:3.12-slim
RUN pip install --no-cache-dir scapy pandas numpy
WORKDIR /app
# Solo el módulo de riesgo: el mismo que usa el dashboard.
COPY risk.py ./
COPY demo/sensor/sensor.py ./sensor.py
COPY demo/sensor/detector.py ./detector.py
CMD ["python", "-u", "sensor.py"]

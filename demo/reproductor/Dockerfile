FROM python:3.12-slim
RUN pip install --no-cache-dir scapy
WORKDIR /app
COPY demo/reproductor/reproducir.py ./reproducir.py
CMD ["python", "-u", "reproducir.py"]

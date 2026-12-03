FROM python:3.12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark tcpdump iproute2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt maxminddb brotli
COPY . .
ENV NETMON_HOST=0.0.0.0 NETMON_DATA_DIR=/data PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 9000
# Live capture needs: docker run --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN ...
ENTRYPOINT ["python3", "advanced_packet_monitor.py"]

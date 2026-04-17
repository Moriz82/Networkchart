FROM python:3.13-slim

# Scapy needs libpcap at runtime; tini for clean signal forwarding.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        tini \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install deps first for cache friendliness.
COPY pyproject.toml README.md ./
COPY networkchart ./networkchart
RUN pip install --no-cache-dir .

EXPOSE 8088

ENTRYPOINT ["/usr/bin/tini", "--", "python", "-m", "networkchart"]
CMD ["--host", "0.0.0.0", "--port", "8088"]

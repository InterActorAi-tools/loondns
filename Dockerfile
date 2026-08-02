FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY loondns ./loondns
COPY templates ./templates
COPY static ./static

# DNS (53 udp+tcp) and the web/API port.
EXPOSE 53/udp 53/tcp 8000

# Run the DNS server and web app in one process. Split into two services
# (command: python -m loondns web  /  dns) if you prefer.
CMD ["python", "-m", "loondns", "all"]

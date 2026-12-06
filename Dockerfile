FROM debian:bookworm-20261123-slim

ARG VERSION=dev
# TZ: the container's time zone, the default for schedule times (Settings > Ansible > Schedules can
# override it). Set it to an IANA name such as America/New_York when running the container.
ENV PYTHONUNBUFFERED=1 \
    TZ=UTC \
    ULMO_DATA_DIR=/data \
    ULMO_VERSION=$VERSION \
    PATH="/opt/venv/bin:$PATH"

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 \
        python3-venv \
        git \
        openssh-client \
        sshpass \
        ca-certificates \
        tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY tests ./tests

RUN mkdir -p /data
VOLUME ["/data"]

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# OSINT Service: проверка номеров инструментом Personal OSINT Toolkit (vendor/) и ников через Maigret.
# urx — история сайтов в веб-архивах (hahwul/urx, MIT).
FROM rust:1-slim AS urx
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/* \
 && cargo install urx --locked --version 0.11.0

FROM python:3.13-slim
RUN useradd --system --uid 10001 tip
WORKDIR /app
COPY requirements.txt requirements-maigret.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
 && python3 -m venv /opt/maigret && /opt/maigret/bin/pip install --no-cache-dir -r requirements-maigret.txt
ENV OSINT_MAIGRET_PYTHON=/opt/maigret/bin/python
COPY --from=urx /usr/local/cargo/bin/urx /usr/local/bin/urx
ENV OSINT_URX=/usr/local/bin/urx
COPY public_sources.py job_control.py job_worker.py service.py osint_modules.py username_candidates.py ./
COPY vendor ./vendor
USER tip
ENV PYTHONUNBUFFERED=1
CMD ["python3", "service.py"]

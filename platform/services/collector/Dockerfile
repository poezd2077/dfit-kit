# Collector Service: сбор индикаторов из открытых источников.
FROM python:3.13-slim
RUN useradd --system --uid 10001 tip
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY collector.py service.py ./
USER tip
ENV PYTHONUNBUFFERED=1
CMD ["python3", "service.py"]

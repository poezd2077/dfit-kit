# OSINT Service: проверка номеров инструментом Personal OSINT Toolkit (vendor/).
FROM python:3.13-slim
RUN useradd --system --uid 10001 tip
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY service.py ./
COPY vendor ./vendor
USER tip
ENV PYTHONUNBUFFERED=1
CMD ["python3", "service.py"]

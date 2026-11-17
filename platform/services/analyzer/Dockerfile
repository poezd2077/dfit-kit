# Analyzer Service: только стандартная библиотека Python, зависимостей нет.
FROM python:3.13-slim
RUN useradd --system --uid 10001 tip
WORKDIR /app
COPY analysis.py enrich.py service.py ./
USER tip
ENV PYTHONUNBUFFERED=1
CMD ["python3", "service.py"]

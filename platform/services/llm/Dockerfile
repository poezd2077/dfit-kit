# Только стандартная библиотека Python.
FROM python:3.13-slim
RUN useradd --system --uid 10001 tip
WORKDIR /app
COPY service.py management.py job_control.py job_worker.py ./
USER tip
ENV PYTHONUNBUFFERED=1
CMD ["python3", "service.py"]

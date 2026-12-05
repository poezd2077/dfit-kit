FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr tesseract-ocr-eng tesseract-ocr-rus tesseract-ocr-kaz poppler-utils util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 tip
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY ocr.py service.py faces_worker.py image_worker.py audio_worker.py audio_engine.py ./
USER tip
ENV PYTHONUNBUFFERED=1
CMD ["python3", "service.py"]

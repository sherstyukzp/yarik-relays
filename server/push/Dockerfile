FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --system --uid 10002 push && install -d -o push /data
COPY gateway.py .
USER push
CMD ["python", "gateway.py"]

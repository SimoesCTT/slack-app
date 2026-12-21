FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src/ ./src/
RUN useradd -m appuser && mkdir -p /data && chown appuser /data
USER appuser
ENV PORT=3000 SLACK_DATA_DIR=/data
EXPOSE 3000
CMD ["gunicorn", "--bind", "0.0.0.0:3000", "--workers", "1", "--chdir", "src", "app:flask_app"]

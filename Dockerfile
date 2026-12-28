FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --create-home app && mkdir /data && chown app /data
USER app
ENV SECDASH_HOST=0.0.0.0 SECDASH_OPEN_BROWSER=0 SECDASH_DATA_DIR=/data PYTHONUNBUFFERED=1
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import os,urllib.request as u; u.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT','8080'), timeout=4)"
# Hosts such as Render / Cloud Run / Fly tell the app its port through $PORT
CMD ["sh", "-c", "SECDASH_PORT=${PORT:-8080} exec python run.py"]

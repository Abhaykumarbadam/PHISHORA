# Phishora AI - production container
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PHISHORA_PUBLIC=1 \
    PORT=7860

WORKDIR /app
COPY requirements.txt requirements-deploy.txt ./
RUN pip install --no-cache-dir -r requirements-deploy.txt

# Only what the application needs at run time (no datasets, no experiment results)
COPY phishora ./phishora
COPY webapp ./webapp
COPY models/url_model.json models/url_model_meta.json models/page_model.json models/page_model_xgb.json models/risk_config.json ./models/

# Run as an unprivileged user; the SQLite history lives in a writable folder
RUN useradd --create-home phishora && mkdir -p /app/var && chown -R phishora /app/var
USER phishora
ENV PHISHORA_DB=/app/var/phishora_history.sqlite3

EXPOSE 7860
CMD ["/bin/sh", "-c", "exec gunicorn --chdir webapp app:app --bind 0.0.0.0:${PORT:-7860} --workers ${WEB_CONCURRENCY:-1} --threads 4 --timeout 30 --access-logfile -"]

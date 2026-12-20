FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt 'gunicorn==26.2.0' \
    && mkdir instance && chown 10001:10001 instance
COPY app.py wsgi.py public_api.py ./
COPY telemetry/ telemetry/
COPY intelligence/ intelligence/
COPY integrations/ integrations/
COPY templates/ templates/
COPY static/ static/
USER 10001:10001
ENTRYPOINT ["gunicorn", "--no-control-socket", "--worker-tmp-dir", "/tmp", "--threads", "4", "--forwarded-allow-ips="]
CMD ["--bind", "0.0.0.0:8080", "wsgi:api"]

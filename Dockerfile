# ---------------------------------------------------------------- runtime ---
FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN groupadd --gid 10001 app \
 && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
COPY scripts/entrypoint.sh scripts/generate_secrets.py scripts/seed.py scripts/prepare_test_db.py \
     scripts/audit_reconcile.py ./scripts/
RUN chmod 0555 scripts/*.sh scripts/*.py && chown -R root:root /srv && chmod -R a-w /srv
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
  CMD python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=3).status == 200 else 1)"
ENTRYPOINT ["/srv/scripts/entrypoint.sh"]
CMD ["serve"]

# ------------------------------------------------------------------- test ---
FROM runtime AS test
USER 0:0
COPY requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY tests ./tests
COPY .env.example ./
COPY scripts/smoke_test.py ./scripts/
HEALTHCHECK NONE
CMD ["test"]

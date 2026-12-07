FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
# Base tags can lag security updates. Apply available Debian fixes when the
# image is built; running containers still require regular rebuilds.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-lock.txt ./
RUN pip install --no-cache-dir -r requirements-lock.txt && useradd --system --uid 10001 --no-create-home app
COPY server.py auth.py audit.py audit_export.py mail_backend.py yandex_token.py setup_owner.py setup_yandex.py create_token_key.py migrate_token_store.py encrypt_client_secret.py restore_client_secret.py ./
COPY compose_mail.py mail_mutations.py smtp_backend.py approval_guard.py approval_queue.py approved_actions.py write_tools.py combine_accounts.py setup_identity.py setup_identity_secrets.py keycloak_scopes.py ./
USER 10001:10001
ENTRYPOINT ["python", "server.py"]

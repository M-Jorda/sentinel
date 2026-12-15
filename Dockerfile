# Development image, shared by the `web` and `worker` services.
FROM python:3.12-slim

# No .pyc files, unbuffered stdout (logs appear immediately), quieter pip.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Non-root user. UID 1000 matches the usual host user, so files created
# through the bind mount (migrations, media) stay owned by you.
RUN useradd --create-home --uid 1000 app

# Install dependencies before copying the code: this layer is cached
# and only rebuilt when the requirements change.
COPY requirements.txt requirements-dev.txt ./
RUN pip install -r requirements-dev.txt

COPY --chown=app:app . .
USER app

EXPOSE 8000
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]

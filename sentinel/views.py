"""Infrastructure views (not part of the incidents/evals domain)."""

import httpx
import redis
from django.conf import settings
from django.db import DatabaseError, connection
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_GET

CHECK_TIMEOUT_SECONDS = 2


def check_database() -> bool:
    """Return True if PostgreSQL answers a trivial query."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        return True
    except DatabaseError:
        return False


def check_redis() -> bool:
    """Return True if Redis answers PING."""
    try:
        client = redis.Redis.from_url(
            settings.REDIS_URL,
            socket_connect_timeout=CHECK_TIMEOUT_SECONDS,
            socket_timeout=CHECK_TIMEOUT_SECONDS,
        )
        return bool(client.ping())
    except redis.RedisError:
        return False


def check_ollama() -> bool:
    """Return True if the Ollama HTTP API answers."""
    try:
        response = httpx.get(f"{settings.OLLAMA_BASE_URL}/api/tags", timeout=CHECK_TIMEOUT_SECONDS)
        return response.status_code == 200
    except httpx.HTTPError:
        return False


@require_GET
def health(request: HttpRequest) -> JsonResponse:
    """Report the state of each dependency.

    Returns 503 if a *required* dependency (database, Redis) is down.
    Ollama is reported but not required: the app still works without an LLM.
    """
    checks = {
        "database": check_database(),
        "redis": check_redis(),
        "ollama": check_ollama(),
    }
    healthy = checks["database"] and checks["redis"]
    return JsonResponse(
        {"status": "ok" if healthy else "degraded", "checks": checks},
        status=200 if healthy else 503,
    )

# syntax=docker/dockerfile:1.7
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
COPY knowledge ./knowledge
COPY playbooks ./playbooks
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[api]"

FROM python:3.12-slim
RUN useradd --create-home --uid 10001 socrates
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels
WORKDIR /app
COPY tenants ./tenants
# Named volumes inherit this ownership, so the non-root user can write its state.
RUN mkdir -p /app/state && chown socrates:socrates /app/state
USER socrates
ENV SOCRATES_OLLAMA_URL=http://ollama:11434 \
    PYTHONUNBUFFERED=1
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; sys.exit(urllib.request.urlopen('http://127.0.0.1:8080/healthz').status!=200)"
# 0.0.0.0 inside the container only; publish the port on 127.0.0.1 (see compose file).
CMD ["socrates", "serve", "--tenants", "tenants", "--state", "/app/state", "--host", "0.0.0.0", "--port", "8080"]

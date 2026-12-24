ARG PYTHON_VERSION=3.12-alpine
ARG PYTHON_DIGEST=sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
FROM docker.io/library/python:${PYTHON_VERSION}@${PYTHON_DIGEST}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN addgroup -g 10003 -S hubconsole \
    && adduser -u 10003 -S -G hubconsole -h /app -s /sbin/nologin hubconsole

WORKDIR /app
COPY --chown=10003:10003 compatibility.py server.py /app/
COPY --chown=10003:10003 static /app/static

USER 10003:10003
EXPOSE 8090

HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=3).read()"]

ENTRYPOINT ["python3", "/app/server.py"]

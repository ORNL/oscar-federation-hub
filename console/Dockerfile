ARG PYTHON_VERSION=3.12-alpine
FROM docker.io/library/python:${PYTHON_VERSION}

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

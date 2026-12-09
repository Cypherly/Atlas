FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
WORKDIR /app
COPY atlas.py catalogue.py references.py trace.py atlas-go-index reviewer.py sandbox/worker.py ./
COPY javaresources.py javaflow.py pythonflow.py source_safety.py ./
COPY parser_vendor/ ./parser_vendor/
USER 65534:65534
ENTRYPOINT ["python","-B","worker.py"]

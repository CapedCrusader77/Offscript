FROM python:3.12-slim
WORKDIR /opt/range
COPY offscript/isolation/*.py isolation/
USER 65532:65532
ENTRYPOINT ["python", "-B", "-E", "-s", "-m", "isolation.worker"]

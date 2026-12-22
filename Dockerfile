# Pinned to the image index. Its linux/amd64 layers match the measured worker images.
FROM python:3.12.16-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
WORKDIR /opt/range
COPY offscript/isolation/*.py isolation/
USER 65532:65532
ENTRYPOINT ["python", "-B", "-E", "-s", "-m", "isolation.worker"]

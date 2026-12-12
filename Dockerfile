FROM python:3.13-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ccache \
    patchelf \
    libssl-dev \
    libffi-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --upgrade pip setuptools wheel nuitka ordered-set zstandard click cryptography

WORKDIR /build
COPY vpn-tool.py /build/vpn-tool.py

RUN python -m nuitka \
    --onefile \
    --assume-yes-for-downloads \
    --output-filename=vpn-tool \
    --output-dir=/out \
    /build/vpn-tool.py

FROM scratch AS artifact
COPY --from=0 /out/vpn-tool /vpn-tool

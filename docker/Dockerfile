FROM python:3.12-slim

LABEL org.opencontainers.image.title="heisenberg-apk" \
      org.opencontainers.image.description="Android APK static analysis with verifiable evidence (CLI-first, MCP-thin)" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /src
COPY . /src

# Core + CLI only by default. Add engines with e.g.:
#   RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jre-headless && rm -rf /var/lib/apt/lists/*
#   RUN pip install /src[full]
RUN pip install --no-cache-dir /src

# The image is a CLI first; MCP transport runs via: docker run heisenberg mcp
ENTRYPOINT ["heisenberg"]
CMD ["doctor"]

FROM mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199
RUN apt-get update -qq && apt-get install -y --no-install-recommends libnss3-tools openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
COPY ops/browser/package.json ops/browser/package-lock.json ./
RUN npm ci
COPY ops/browser/direct-workspace.mjs ops/browser/direct-capture-workspace.mjs ./

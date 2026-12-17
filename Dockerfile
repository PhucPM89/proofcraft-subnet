FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates gnupg build-essential \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY packages/proofcraft-core/package.json ./packages/proofcraft-core/
RUN cd packages/proofcraft-core && npm install --no-audit --no-fund

COPY python/requirements.txt ./python/
RUN pip install --no-cache-dir -r python/requirements.txt

COPY packages/proofcraft-core ./packages/proofcraft-core
RUN cd packages/proofcraft-core && npm run build

COPY scripts ./scripts
COPY python ./python

ENV PYTHONPATH=/app/python
CMD ["python", "python/neurons/validator.py", "--help"]

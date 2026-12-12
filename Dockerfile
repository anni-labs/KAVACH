# Pinned multi-arch manifest digest verified via Docker Hub library/node tag API
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

# Install Tesseract CLI for genuine receipt OCR with minimal container memory footprint
# (NotoSansDevanagari-Regular.ttf for Unicode HI/MR PDFs is bundled under assets/fonts/)
RUN apt-get update \
  && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=optional --ignore-scripts \
  && npm install --no-save --no-audit --no-fund jsqr@1.4.0 \
  && mkdir -p /data /app/data \
  && chown -R node:node /app /data \
  && chmod 700 /data /app/data

COPY --chown=node:node . .

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3456 \
    KAVACH_ENABLE_LOCAL_MODEL=false \
    KAVACH_ALLOW_RUNTIME_MODEL_DOWNLOAD=false

USER node

EXPOSE 3456

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 3456) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["node", "server.js"]

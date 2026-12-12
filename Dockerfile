FROM node:22-bookworm-slim

# Install Tesseract CLI for genuine receipt OCR with minimal container memory footprint
RUN apt-get update \
  && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=optional --ignore-scripts \
  && npm install --no-save --no-audit --no-fund jsqr@^1.4.0

COPY . .

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3456 \
    KAVACH_ENABLE_LOCAL_MODEL=false

EXPOSE 3456

CMD ["node", "server.js"]

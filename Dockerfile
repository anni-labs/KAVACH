FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 TRUST_PROXY=true KAVACH_DB_PATH=/data/kavach.db HF_HOME=/data/hf
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY . .
EXPOSE 3456
CMD ["node", "server.js"]

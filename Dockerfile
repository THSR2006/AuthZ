FROM node:24-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY index.js ./
COPY src/ ./src/
COPY scripts/ ./scripts/
COPY database/ ./database/
USER node
EXPOSE 3000
CMD ["node", "index.js"]

# two images from one file: docker build --target api . and docker build --target web .

FROM node:22-slim AS api
ENV NODE_ENV=production HOST=0.0.0.0
WORKDIR /app/backend
COPY backend/package.json backend/package-lock.json ./
RUN npm ci --omit=dev --no-fund --no-audit
COPY backend/src ./src
COPY backend/scripts ./scripts
COPY backend/data ./data
COPY database /app/database
# a private checkout has folders only its owner can open, and COPY keeps that
RUN chmod -R a+rX src scripts data /app/database
USER node
EXPOSE 3001
HEALTHCHECK --interval=5s --timeout=3s --retries=20 \
    CMD node -e "fetch('http://127.0.0.1:3001/health').then(r => process.exit(r.ok ? 0 : 1), () => process.exit(1))"
CMD ["node", "src/server.js"]

FROM node:22-slim AS build
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY frontend ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.29-alpine AS web
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build --chmod=0755 /app/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD wget -qO /dev/null http://127.0.0.1:8080/ || exit 1

FROM node:22-alpine
# Security: pull Alpine fixes that the base image does not ship yet (e.g. zlib 1.4, CVE-2026-4738)
RUN apk upgrade --no-cache
WORKDIR /app
COPY server.js .
EXPOSE 3000
CMD ["node", "--experimental-sqlite", "server.js"]

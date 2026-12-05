# Alpine 3.24 pinned (SEC-69): node:22-alpine moved to Alpine 3.25, whose busybox 1.38
# has three high CVEs without a fix yet (CVE-2026-38753/-38754/-38755). Back to
# node:22-alpine once Alpine 3.25 ships fixes.
FROM node:22-alpine3.24
# Security: pull Alpine fixes that the base image does not ship yet (e.g. zlib 1.4, CVE-2026-4738)
# SEC-69/SEC-47: remove npm/npx/corepack/yarn from the runtime image (not needed at runtime;
# the bundled npm carries most of the scanner findings).
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
       /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
       /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*
WORKDIR /app
COPY server.js .
# SEC-71: run as the unprivileged "node" user (uid 1000). The /app/data volume
# must belong to 1000:1000 (one-time chown of the existing volume on rollout).
RUN mkdir -p /app/data && chown -R node:node /app/data
USER node
EXPOSE 3000
CMD ["node", "--experimental-sqlite", "server.js"]

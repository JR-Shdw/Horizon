FROM docker.io/library/nginx:stable-alpine@sha256:3bc3836dc0be3b811f238210360bf8e7ca8a2d0effdae46160bf1f3578710051

# OCI labels for Docker Hub / GHCR / Gitea registry display.
ARG VERSION=dev
ARG REVISION=unknown
ARG CREATED=unknown
LABEL org.opencontainers.image.title="rhorizon-frontend" \
      org.opencontainers.image.description="Resurgamus Horizon, UI layer (Nginx + SPA) in front of the rhorizon vault API." \
      org.opencontainers.image.url="https://github.com/JR-Shdw/Horizon" \
      org.opencontainers.image.source="https://github.com/JR-Shdw/Horizon" \
      org.opencontainers.image.documentation="https://raw.githubusercontent.com/JR-Shdw/Horizon/main/README.md" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.vendor="Resurgamus" \
      org.opencontainers.image.authors="shdw <horizon@resurgamus.com>" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

ARG SOURCE_DATE_EPOCH=315532800
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}

RUN rm /etc/nginx/conf.d/default.conf && \
    # Pre-create cache dirs with nginx user ownership (uid 101)
    mkdir -p /var/cache/nginx/client_temp \
             /var/cache/nginx/proxy_temp \
             /var/cache/nginx/fastcgi_temp \
             /var/cache/nginx/uwsgi_temp \
             /var/cache/nginx/scgi_temp && \
    chown -R nginx:nginx /var/cache/nginx

# HTTP config (always active)
COPY nginx.conf /etc/nginx/templates/default.conf.template
# TLS config (activated by 15-tls-setup.sh if TLS_ENABLED=true)
COPY nginx-tls.conf /etc/nginx/templates/tls.conf.tpl
# Entrypoint hook: rename .tpl -> .template before envsubst runs
COPY 15-tls-setup.sh /docker-entrypoint.d/15-tls-setup.sh
RUN chmod +x /docker-entrypoint.d/15-tls-setup.sh
# Entrypoint hook: reload nginx when the api container's address changes.
# nginx resolves an upstream once, at config load, so a recreated api leaves
# the frontend 502ing on a dead address until something reloads it.
COPY 25-upstream-watch.sh /docker-entrypoint.d/25-upstream-watch.sh
RUN chmod +x /docker-entrypoint.d/25-upstream-watch.sh

# Bound the worker count at BUILD time.
#
# The stock config is `worker_processes auto`, which means one worker per CPU.
# Against the compose pids_limit that is a fork storm on any large host: on a
# 32-core machine nginx tried to spawn 32 workers into a 20-pid budget and
# logged 15 "fork() failed while spawning worker process (11: Resource
# temporarily unavailable)" alerts before settling, leaving no pid budget for
# anything else in the container.
#
# It has to be fixed here rather than at runtime: the container is read_only
# with a tmpfs only on /etc/nginx/conf.d, so the image's own
# 30-tune-worker-processes.sh cannot rewrite /etc/nginx/nginx.conf and the
# `auto` silently stands.
#
# Four is ample for a TLS terminator in front of a vault -- nginx is
# event-driven, so workers cap CPU parallelism, not connection count.
RUN sed -i 's/^worker_processes.*/worker_processes 4;/' /etc/nginx/nginx.conf

COPY index.html /usr/share/nginx/html/index.html
COPY sw.js /usr/share/nginx/html/sw.js
COPY manifest.json /usr/share/nginx/html/manifest.json
COPY favicon.ico /usr/share/nginx/html/favicon.ico
COPY favicon.svg /usr/share/nginx/html/favicon.svg
COPY icons/ /usr/share/nginx/html/icons/
COPY css/ /usr/share/nginx/html/css/
COPY js/ /usr/share/nginx/html/js/

# Force readable perms regardless of source file modes (otherwise a 0600
# source file becomes 0600 in the image, and nginx (uid 101) gets 403).
RUN find /usr/share/nginx/html -type f -exec chmod 644 {} + && \
    find /usr/share/nginx/html -type d -exec chmod 755 {} +

# nginx 1.30.7 fixes CVE-2026-113425, CVE-2026-121810, CVE-2026-123007,
# CVE-2026-123633 and CVE-2026-123634.
# The pinned Alpine base includes the libuuid,
# libexpat, libx11, PCRE2 and TIFF security fixes on amd64 and arm64.
# curl is required at runtime by the compose healthcheck.
# Require the Brotli, curl, Expat, libxml2 and libxslt security fixes, including
# CVE-2026-111497, CVE-2026-92392, CVE-2026-117610, CVE-2026-118370,
# CVE-2026-87636 and CVE-2026-9947.
# libxml2 2.13.9-r5 includes CVE-2026-11979 and the CVE-2026-86138,
# CVE-2026-86139, CVE-2026-86140, CVE-2026-86142, CVE-2026-86143
# and CVE-2026-86144 fixes.
RUN apk add --no-cache \
    'brotli-libs>=1.2.1-r0' \
    'busybox>=1.37.0-r32' \
    'busybox-binsh>=1.37.0-r32' \
    'curl>=8.23.0-r0' \
    'libcrypto3>=3.5.10-r0' \
    'libcurl>=8.23.0-r0' \
    'libexpat>=2.10.0-r0' \
    'libssl3>=3.5.10-r0' \
    'libxml2>=2.13.9-r5' \
    'libxslt>=1.1.43-r4' \
    'ssl_client>=1.37.0-r32'

ENV MAX_BODY_API=1m
ENV MAX_BODY_BACKUP=100m
# API upstream host:port for the nginx proxy_pass. Default = the compose
# service name; the k8s/helm deployment overrides it (e.g. rhorizon-api:8200).
ENV API_UPSTREAM=api:8200
ENV TLS_ENABLED=false
ENV TLS_CERT=/certs/cert.pem
ENV TLS_KEY=/certs/key.pem

EXPOSE 8200 8443

FROM ghcr.io/xtls/xray-core:latest AS xray

FROM debian:12-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends openssh-server nodejs qrencode ca-certificates && \
    rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
COPY server.js extra.js start.sh /app/
EXPOSE 8080
CMD ["bash", "/app/start.sh"]

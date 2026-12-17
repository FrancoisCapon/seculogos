FROM nginxinc/nginx-unprivileged:1.27-alpine

COPY --chown=101:101 default.conf /etc/nginx/conf.d/default.conf

USER 101:101
EXPOSE 8080

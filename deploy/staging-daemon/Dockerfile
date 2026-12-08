# STAGING ONLY: the same sbo-daemon binary as deploy/sbo-daemon, run on an sbo
# local chain instead of Avail (dokku app da-staging). Built by
# .github/workflows/stage-daemon.yml on top of the daemon image it has just
# built for the same commit.
ARG BASE=ghcr.io/vthunder/sbo-daemon:staging
FROM ${BASE}
COPY deploy/staging-daemon/config.toml /app/config.toml
COPY deploy/staging-daemon/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh
CMD ["/app/entrypoint.sh"]

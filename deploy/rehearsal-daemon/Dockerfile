# REHEARSAL ONLY (protocol v2 cutover): the same sbo-daemon binary as
# deploy/sbo-daemon, run on an sbo local chain instead of Avail. Built by
# .github/workflows/v2-image.yml on top of the `v2` daemon image. Remove this
# directory and that workflow once v2 is on main.
FROM ghcr.io/vthunder/sbo-daemon:v2
COPY deploy/rehearsal-daemon/config.toml /app/config.toml
COPY deploy/rehearsal-daemon/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh
CMD ["/app/entrypoint.sh"]

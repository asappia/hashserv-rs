FROM ubuntu:24.04
ARG PROFILE=release
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY target/${PROFILE}/hashserv-rs /usr/local/bin/hashserv-rs
COPY LICENSE /usr/share/doc/hashserv-rs/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hashserv-rs"]

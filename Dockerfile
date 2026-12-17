FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
LABEL org.opencontainers.image.title="hashserv-rs" \
      org.opencontainers.image.description="BitBake hash equivalence server and optional SSO credential portal" \
      org.opencontainers.image.licenses="GPL-2.0-only"
COPY --chmod=0555 target/release/hashserv-rs /usr/local/bin/hashserv-rs
COPY --chmod=0444 LICENSE /usr/share/doc/hashserv-rs/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hashserv-rs"]

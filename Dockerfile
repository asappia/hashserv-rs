FROM gcr.io/distroless/cc-debian13:nonroot
LABEL org.opencontainers.image.title="hashserv-rs" \
      org.opencontainers.image.description="BitBake hash equivalence server and optional SSO credential portal" \
      org.opencontainers.image.licenses="GPL-2.0-only"
COPY --chmod=0555 target/release/hashserv-rs /usr/local/bin/hashserv-rs
COPY --chmod=0444 LICENSE /usr/share/doc/hashserv-rs/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/hashserv-rs"]

# Builds roaming-console, the unified management console (Web UI + config-pull server).
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/roaming-console ./cmd/roaming-console \
 && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/roaming-console /roaming-console
# Pre-create /data owned by the nonroot user so a fresh named volume is writable.
COPY --from=build --chown=65532:65532 /out/data /data
VOLUME /data
EXPOSE 8080
# distroless has no shell or curl; the binary probes itself.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/roaming-console", "-healthcheck", "http://127.0.0.1:8080/readyz"]
ENTRYPOINT ["/roaming-console"]
CMD ["-listen=:8080", "-config=/data/roaming-config.yaml", "-audit-log=/data/audit.jsonl"]

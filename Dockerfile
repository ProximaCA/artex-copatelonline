FROM golang:1.26-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS build
WORKDIR /src
COPY . .
ARG VERSION=v3.2.0
RUN mkdir -p /out/data/projects && \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /copatel ./cmd/copatel

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /copatel /copatel
COPY --from=build --chown=65532:65532 /out/data /data
VOLUME ["/data"]
ENV COPATEL_TELEMETRY_FILE=/data/telemetry.jsonl
ENV COPATEL_PROJECTS_DIR=/data/projects
EXPOSE 8790
ENTRYPOINT ["/copatel"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8790"]

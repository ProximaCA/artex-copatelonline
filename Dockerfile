FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY . .
ARG VERSION=v2.9.0
RUN mkdir -p /out/data/projects && \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /copatel ./cmd/copatel

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /copatel /copatel
COPY --from=build --chown=65532:65532 /out/data /data
VOLUME ["/data"]
ENV COPATEL_TELEMETRY_FILE=/data/telemetry.jsonl
ENV COPATEL_PROJECTS_DIR=/data/projects
EXPOSE 8790
ENTRYPOINT ["/copatel"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8790"]

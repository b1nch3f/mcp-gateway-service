# MCP gateway image. Build with BuildKit straight into k3s:
#   buildctl --addr unix:///run/buildkit/buildkitd.sock build --frontend dockerfile.v0 \
#     --local context=. --local dockerfile=. --output type=image,name=docker.io/local/mcp-gateway:dev
FROM docker.io/library/golang:1.27.4 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/gateway

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gateway /gateway
USER nonroot:nonroot
ENTRYPOINT ["/gateway"]

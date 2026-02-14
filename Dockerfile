FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/mcp-guard ./cmd/mcp-guard

FROM gcr.io/distroless/static-debian12
COPY --from=builder /out/mcp-guard /usr/local/bin/mcp-guard
ENTRYPOINT ["/usr/local/bin/mcp-guard"]

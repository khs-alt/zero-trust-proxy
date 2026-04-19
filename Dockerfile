FROM golang:alpine AS builder

RUN apk add --no-cache git

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download 2>/dev/null || true

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /ztproxy ./cmd/ztproxy/

FROM alpine:3.19

RUN apk add --no-cache ca-certificates curl

COPY --from=builder /ztproxy /usr/local/bin/ztproxy
COPY configs/ /etc/ztproxy/configs/

WORKDIR /etc/ztproxy

EXPOSE 8080

ENTRYPOINT ["ztproxy"]
CMD ["-config", "/etc/ztproxy/configs/config.yaml"]

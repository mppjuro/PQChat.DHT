# Multi-stage static build for persistent PQChat.DHT go-libp2p Kad-DHT peers.
FROM golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go kad_wire.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/pqchat-libp2p-peer .

FROM alpine:3.21

RUN adduser -D -H -s /sbin/nologin pqchat && \
    mkdir -p /var/lib/pqchat-libp2p && \
    chown pqchat:pqchat /var/lib/pqchat-libp2p

COPY --from=builder /out/pqchat-libp2p-peer /usr/local/bin/pqchat-libp2p-peer

USER pqchat
VOLUME ["/var/lib/pqchat-libp2p"]
EXPOSE 4001 41001

ENTRYPOINT ["/usr/local/bin/pqchat-libp2p-peer"]
CMD ["--listen-host", "0.0.0.0", "--libp2p-port", "4001", "--bridge-port", "41001", "--identity-file", "/var/lib/pqchat-libp2p/identity.key"]

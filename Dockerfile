FROM golang:1.27.0-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/bearly-secure ./cmd/server && \
    CGO_ENABLED=0 go build -o /out/bearly-attacker-lab ./cmd/attackerlab

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && \
    addgroup -S bearly && adduser -S -G bearly bearly
WORKDIR /app
COPY --from=builder /out/bearly-secure /out/bearly-attacker-lab ./
COPY --from=builder /src/attacker-lab ./attacker-lab
COPY --from=builder /src/web ./web
COPY --from=builder /src/data/uploads/mystery-shack-tax-exemption.pdf ./data/uploads/
RUN chown -R bearly:bearly /app/data
USER bearly
CMD ["./bearly-secure"]
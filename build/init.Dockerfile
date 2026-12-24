FROM golang:1.27-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o rootseal ./cmd/rootseal

FROM alpine:3.23
RUN apk --no-cache add ca-certificates cryptsetup
WORKDIR /root/

COPY --from=builder /app/rootseal /usr/local/bin/rootseal
RUN chmod +x /usr/local/bin/rootseal

ENTRYPOINT ["rootseal"]

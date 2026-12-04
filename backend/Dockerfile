FROM golang:1.23-alpine AS build
WORKDIR /src
RUN apk add --no-cache ca-certificates git
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/scagent ./cmd/server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates git openssh-client tzdata && adduser -D -u 10001 scagent
WORKDIR /app
COPY --from=build /out/scagent /usr/local/bin/scagent
COPY migrations ./migrations
RUN mkdir -p /data/scagent/uploads /tmp/scagent/tasks && chown -R scagent:scagent /data/scagent /tmp/scagent/tasks
USER scagent
EXPOSE 8080
ENTRYPOINT ["scagent"]

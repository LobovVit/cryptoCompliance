FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /cryptocompliance .

FROM alpine:3.21
RUN addgroup -S app && adduser -S -G app app
USER app
COPY --from=build /cryptocompliance /usr/local/bin/cryptocompliance
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/cryptocompliance"]

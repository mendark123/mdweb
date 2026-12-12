# mdweb-filter: ICAP content filter (Go, no external dependencies)
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mdweb-filter .

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/mdweb-filter /mdweb-filter
EXPOSE 1344
ENTRYPOINT ["/mdweb-filter"]

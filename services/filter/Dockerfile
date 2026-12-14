# mdweb-filter: ICAP content filter (Go standard library; optional Brotli decoder)
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY phrases/ ./phrases/
# Brotli decoding for content analysis uses github.com/andybalholm/brotli (MIT).
# If it cannot be downloaded, the filter is built without it (servers are then
# asked for gzip instead).
RUN (go get github.com/andybalholm/brotli@v1.2.2 \
     && CGO_ENABLED=0 go build -tags brotli -trimpath -ldflags="-s -w" -o /out/mdweb-filter . \
     && echo "mdweb-filter: built with Brotli support") \
 || (echo "mdweb-filter: building without Brotli support" \
     && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mdweb-filter .)

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/mdweb-filter /mdweb-filter
EXPOSE 1344
ENTRYPOINT ["/mdweb-filter"]

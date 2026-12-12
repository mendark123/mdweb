# mdweb-admin: interfața web de administrare (Go, fără dependențe externe)
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY web/ ./web/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mdweb-admin .

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/mdweb-admin /mdweb-admin
EXPOSE 8443
ENTRYPOINT ["/mdweb-admin"]

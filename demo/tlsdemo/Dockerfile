# Build from the repository root:
#   docker build -f demo/tlsdemo/Dockerfile -t shorguard-tlsdemo:dev .
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY demo/tlsdemo ./demo/tlsdemo
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/tlsdemo ./demo/tlsdemo

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tlsdemo /tlsdemo
ENTRYPOINT ["/tlsdemo"]

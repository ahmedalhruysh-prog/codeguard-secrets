FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ cmd/
COPY scan/ scan/
COPY discovery/ discovery/
COPY detectors/ detectors/
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /codeguard ./cmd/codeguard

FROM scratch
COPY --from=build /codeguard /codeguard
USER 65532:65532
ENTRYPOINT ["/codeguard"]

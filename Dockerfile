FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ cmd/
COPY scan/ scan/
COPY discovery/ discovery/
COPY detectors/ detectors/
COPY gitscan/ gitscan/
COPY findings/ findings/
COPY policy/ policy/
COPY config/ config/
COPY reporting/ reporting/
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /codeguard ./cmd/codeguard

FROM alpine/git@sha256:9715cfe170c5ace9f686bf65e325bca30296b8ad7ba20a910e4db2df17a224d5 AS git
FROM scratch
COPY --from=git /usr/bin/git /usr/bin/git
COPY --from=git /lib/ld-musl-*.so.1 /lib/
COPY --from=git /usr/lib/libpcre2-8.so.* /usr/lib/
COPY --from=git /usr/lib/libz.so.* /usr/lib/
ENV PATH=/usr/bin
COPY --from=build /codeguard /codeguard
USER 65532:65532
ENTRYPOINT ["/codeguard"]

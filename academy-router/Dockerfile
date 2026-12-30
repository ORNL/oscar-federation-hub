ARG GOLANG_VERSION=1.27-alpine
ARG GOLANG_DIGEST=sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
FROM docker.io/library/golang:${GOLANG_VERSION}@${GOLANG_DIGEST} AS builder

WORKDIR /src
COPY go.mod main.go ./

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /academy-router .

FROM scratch
COPY --from=builder /academy-router /academy-router
USER 10004:10004
EXPOSE 8095
HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/academy-router", "-healthcheck"]
ENTRYPOINT ["/academy-router"]

# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

RUN apk add --no-cache bash git make

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG TARGETOS TARGETARCH
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH make static

FROM scratch

COPY --from=builder /src/amicontained2 /usr/bin/amicontained2

ENTRYPOINT [ "/usr/bin/amicontained2" ]

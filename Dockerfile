# Build a static, self-contained binary. The templates, stylesheet, vendored
# HTMX, and the Policy Packs are all embedded, so the runtime image needs nothing
# but the binary.
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /policyproof ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /policyproof /policyproof
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/policyproof"]

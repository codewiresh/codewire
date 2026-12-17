ARG GO_IMAGE=golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

FROM ${GO_IMAGE} AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cw-rex-tailnet .

FROM ${RUNTIME_IMAGE}
COPY --from=builder /out/cw-rex-tailnet /usr/local/bin/cw-rex-tailnet
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cw-rex-tailnet"]

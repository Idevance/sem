# SEM server 最小运行镜像（多阶段；无 apt 操作）。
# 基础镜像 CI 中从 Docker Hub 拉取；本地构建需提前准备：
#   docker pull rust:1-bookworm && docker pull debian:bookworm-slim

FROM rust:1-bookworm AS builder
WORKDIR /build
COPY . .
RUN cargo build --release -p sem-server

FROM debian:bookworm-slim AS runtime
# CA 证书来自 builder（buildpack-deps 自带 ca-certificates），运行层不做任何网络安装。
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /build/target/release/sem-server /usr/local/bin/sem-server
# 非 root 运行。
RUN useradd --system --no-create-home sem
USER sem
EXPOSE 8080
ENV SEM_BIND_ADDR=0.0.0.0:8080
ENTRYPOINT ["/usr/local/bin/sem-server"]

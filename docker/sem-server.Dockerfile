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
# sem-server 经 native-tls 动态链接 OpenSSL —— bookworm-slim 不带 libssl3，
# 必须从 builder（buildpack-deps）复制运行库，否则容器内 exec 即 127
# （0.2.0 镜像首次容器运行实测暴露）。
COPY --from=builder /usr/lib/x86_64-linux-gnu/libssl.so.3 /usr/lib/x86_64-linux-gnu/libssl.so.3
COPY --from=builder /usr/lib/x86_64-linux-gnu/libcrypto.so.3 /usr/lib/x86_64-linux-gnu/libcrypto.so.3
COPY --from=builder /build/target/release/sem-server /usr/local/bin/sem-server
# 非 root 运行。
RUN useradd --system --no-create-home sem
USER sem
EXPOSE 8080
ENV SEM_BIND_ADDR=0.0.0.0:8080
ENTRYPOINT ["/usr/local/bin/sem-server"]

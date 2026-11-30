FROM ubuntu:24.04

RUN apt-get update && apt-get install -y \
    clang \
    llvm \
    libbpf-dev \
    linux-headers-generic \
    linux-tools-common \
    linux-tools-generic \
    iproute2 \
    make \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL https://go.dev/dl/go1.26.3.linux-arm64.tar.gz | tar -C /usr/local -xz
RUN ln -s /usr/include/$(uname -m)-linux-gnu/asm /usr/include/asm
ENV PATH="/usr/local/go/bin:${PATH}"
ENV GOPATH="/root/go"

WORKDIR /bpf
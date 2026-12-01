FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8

RUN sed -i 's|http://archive.ubuntu.com/ubuntu/|http://mirrors.aliyun.com/ubuntu/|g; s|http://security.ubuntu.com/ubuntu/|http://mirrors.aliyun.com/ubuntu/|g' /etc/apt/sources.list \
    && apt-get update && apt-get install -y --no-install-recommends \
    libc6-i386 \
    gcc \
    gcc-multilib \
    make \
    gdb \
    python3 \
    python3-pip \
    python3-dev \
    binutils \
    file \
    less \
    vim-tiny \
    netcat-openbsd \
    strace \
    procps \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple pwntools ROPgadget

WORKDIR /workspace
CMD ["/bin/bash"]

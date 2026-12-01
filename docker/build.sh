#!/usr/bin/env bash
# Build the reproducible Lab 2A environment (Ubuntu 22.04 + libc6-i386 + pwntools).
set -euo pipefail
cd "$(dirname "$0")"
docker build -t rop-ex2a-env:latest .
echo "[OK] image rop-ex2a-env:latest built"

#!/usr/bin/env bash
# Run all eight Lab 2A exploits inside the reproducible Docker environment.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="rop-ex2a-env:latest"
cd "$ROOT"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "[*] image $IMAGE not found, building it ..."
    docker build -t "$IMAGE" docker/
fi

pass=0
fail=0
for s in 01_ret2text 02_ret2shellcode 03_ret2syscall 04_ret2libc1 \
         05_ret2libc2 06_ret2libc3 07_medium_ret2csu 08_advanced_srop; do
    echo
    echo "=================================================================="
    echo "  $s"
    echo "=================================================================="
    if docker run --rm -e TERM=xterm \
        -v "$ROOT":/workspace -w /workspace/exploits \
        "$IMAGE" python3 -u "$s.py"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
    fi
done

echo
echo "=================================================================="
echo "  RESULT: $pass passed, $fail failed (out of 8)"
echo "=================================================================="
[ "$fail" -eq 0 ]

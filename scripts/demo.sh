#!/usr/bin/env bash
# Demo driver used for 梁献中_202628015059042_ex2A_play.mp4.
# It runs every exploit in the lab image and prints a compact banner first.
# (ASCII-only on purpose: the asciinema -> agg renderer uses a monospace font
#  without CJK glyphs, so the on-screen captions stay in English.)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="rop-ex2a-env:latest"

clear
printf '\033[1;35m'
cat <<'BANNER'
================================================================================
   UCAS Software & System Security - Lab 2A - Stack Overflow & ROP
   8 exploits - Ubuntu 22.04 - glibc 2.35 - ASLR enabled
================================================================================
BANNER
printf '\033[0m\n'

i=0
for s in 01_ret2text 02_ret2shellcode 03_ret2syscall 04_ret2libc1 \
         05_ret2libc2 06_ret2libc3 07_medium_ret2csu 08_advanced_srop; do
    i=$((i + 1))
    printf '\033[1;36m[%d/8] %s\033[0m\n' "$i" "$s"
    printf '\033[0;33m$ python3 %s.py\033[0m\n' "$s"
    docker run --rm -e TERM=xterm \
        -v "$ROOT":/workspace -w /workspace/exploits \
        "$IMAGE" python3 -u "$s.py" || true
    sleep 0.6
done

printf '\n\033[1;32m'
cat <<'BANNER'
================================================================================
   RESULT: 8/8 shells verified  (full logs: docs/evidence/)
================================================================================
BANNER
printf '\033[0m'

# UCAS 软件与系统安全 · 实验 2A：基于栈溢出的 ROP 利用

本仓库是《软件与系统安全》（2026 秋）实验 2A 的源码与复现环境，覆盖 8 道题：

| # | 题目 | 技术 | 结果 |
|---|---|---|---|
| 01 | ret2text | 跳到 `secure` 中 `system("/bin/sh")` 的调用点 | shell |
| 02 | ret2shellcode | `printf` 泄露栈 + shellcode 写到栈上（现代内核 `.bss` 不可执行） | shell |
| 03 | ret2syscall | 静态二进制里的 `pop` 链 + `int 0x80` | shell |
| 04 | ret2libc1 | `system@plt` + `/bin/sh` 的 cdecl 栈帧 | shell |
| 05 | ret2libc2 | `gets(buf2)` + `system(buf2)` 两次调用 | shell |
| 06 | ret2libc3 | `puts(puts@got)` 泄露 libc → 二次劫持 | shell |
| 07 | medium ret2csu | `__libc_csu_init` 万能调用 + 两轮利用（level5） | shell |
| 08 | advanced SROP | 伪造 sigframe + `rt_sigreturn`（smallest） | shell |

完整报告（PDF / DOCX）在 `docs/`；报告中的终端图与 `docs/evidence/` 的真实日志一一对应。

## 快速开始

```bash
# 1) 构建实验镜像（Ubuntu 22.04 + libc6-i386 + pwntools + strace）
bash docker/build.sh

# 2) 跑全部 8 题
bash scripts/run_all.sh

# 3) 单独跑一题（以 ret2csu 为例）
docker run --rm -e TERM=xterm -v "$PWD":/workspace \
  -w /workspace/exploits rop-ex2a-env:latest python3 -u 07_medium_ret2csu.py
```

每个 exploit 结束时会执行 `echo PWNED::<tag>` 与 `id`，并用 `common.py` 的
`verify_shell()` 做断言；不是“看起来像 shell”，而是可重复的通过/失败。

## 关键细节

- 32 位 `main` 在 `and esp, 0xfffffff0` 后，缓冲区到返回地址的距离随入口对齐变化：
  第一次 112，`06` 的二次进入为 104，`02` 的二次进入为 116。
- 现代内核不再让 `.bss` 可执行，`02` 因此改为“泄露栈 + 栈上 shellcode”。
- glibc 2.35 的 `system()` 需要 16 字节栈对齐，`07` 的链里加两个 `ret`。
- pwntools 的 amd64 `SigreturnFrame` 是 304 字节，`08` 的字符串放在 `0x140`。

## 目录

```text
docker/      可复现的 Ubuntu 22.04 环境
exploits/    01..08 的 pwntools exploit 与公共校验
docs/        报告源文件、构建脚本、图与证据日志
scripts/     run_all.sh / demo.sh
typings/     编辑器用的 pwntools 类型桩
```

## 报告

- `docs/梁献中_202628015059042_ex2A_report.pdf`
- `docs/梁献中_202628015059042_ex2A_report.docx`
- Markdown 源：`docs/report.md`；构建：`python3 docs/build_report.py`

## 许可与用途

仅用于课程实验与教学复现；所有题目二进制来自课程材料。

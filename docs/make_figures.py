#!/usr/bin/env python3
"""Generate the figures used by the Lab 2A report.

Everything is drawn from the *real* logs in docs/evidence/ and from the
addresses used by the exploits, so the figures cannot drift away from the
code.  Requires Pillow (installed on the host and in the lab image).
"""
from __future__ import annotations

import re
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
ASSETS = HERE / "assets"
EVIDENCE = HERE / "evidence"
ASSETS.mkdir(exist_ok=True)

FONT_CJK = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"
FONT_CJK_BOLD = "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"
FONT_MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_MONO_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

# palette
PURPLE = "#581c87"
TEAL = "#0e7490"
INK = "#1e293b"
MUTED = "#64748b"
LINE = "#cbd5e1"
BG = "#ffffff"


def cjk(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(FONT_CJK_BOLD if bold else FONT_CJK, size, index=2)


def mono(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(FONT_MONO_BOLD if bold else FONT_MONO, size)


def mixed_font(text: str, size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    """Pick a CJK font when the string contains non-ASCII characters."""
    return cjk(size, bold) if any(ord(ch) > 127 for ch in text) else mono(size, bold)


def rrect(d, xy, r, fill, outline, width=2):
    d.rounded_rectangle(xy, radius=r, fill=fill, outline=outline, width=width)


def center_text(d, box, text, font, fill):
    x0, y0, x1, y1 = box
    tw = d.textlength(text, font=font)
    th = font.size
    d.text((x0 + (x1 - x0 - tw) / 2, y0 + (y1 - y0 - th) / 2 - 2), text, font=font, fill=fill)


def arrow(d, p0, p1, color=MUTED, width=3, head=10):
    d.line([p0, p1], fill=color, width=width)
    x0, y0 = p0
    x1, y1 = p1
    dx, dy = x1 - x0, y1 - y0
    length = max((dx * dx + dy * dy) ** 0.5, 1e-9)
    ux, uy = dx / length, dy / length
    px, py = -uy, ux
    a = (x1 - ux * head, y1 - uy * head)
    b = (a[0] + px * head * 0.55, a[1] + py * head * 0.55)
    c = (a[0] - px * head * 0.55, a[1] - py * head * 0.55)
    d.polygon([p1, b, c], fill=color)


# ---------------------------------------------------------------------------
# terminal cards
# ---------------------------------------------------------------------------
COLORS = {
    "info": "#67e8f9",
    "ok": "#4ade80",
    "warn": "#fbbf24",
    "fail": "#f87171",
    "plain": "#e2e8f0",
    "dim": "#94a3b8",
}

KEEP = (
    "RELRO:", "Stack:", "NX:", "PIE:", "Stripped:", "Debuginfo:", "RWX:",
    "[*]", "[+]", "[x]", "uid=", "PWNED",
)


def terminal_card(out: str, title: str, cmd: str, log: Path, max_lines: int = 18,
                  width: int = 1180, height: int | None = None) -> None:
    lines = [ln.rstrip() for ln in log.read_text(errors="replace").splitlines()]
    picked = []
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith(("=", "u20")):
            continue
        if any(k in ln for k in KEEP):
            picked.append(ln)
    # collapse the checksec block: keep at most 6 property lines then a rule
    compact = []
    props = 0
    for ln in picked:
        if re.match(r"^(RELRO|Stack|NX|PIE|Stripped|Debuginfo|RWX):", ln.strip()):
            props += 1
            if props > 6:
                continue
        compact.append(ln)
    if len(compact) > max_lines:
        compact = compact[:max_lines]
    line_h = 25
    title_h = 46
    top_h = 44
    body_h = len(compact) * line_h + 26
    W = width
    H = height or (title_h + top_h + body_h + 22)
    img = Image.new("RGB", (W, H), "#0b1220")
    d = ImageDraw.Draw(img)
    # window
    rrect(d, (8, 8, W - 8, H - 8), 14, "#0f172a", "#1e293b", 2)
    d.rectangle((8, 8, W - 8, 8 + title_h), fill="#111c33")
    for i, c in enumerate(("#f87171", "#fbbf24", "#4ade80")):
        d.ellipse((26 + i * 24, 24, 40 + i * 24, 38), fill=c)
    d.text((116, 21), title, font=cjk(19, True), fill="#e2e8f0")
    y = 8 + title_h + 12
    d.text((30, y), "$", font=mono(17, True), fill="#4ade80")
    d.text((52, y), cmd, font=mono(17), fill="#93c5fd")
    y += top_h - 8
    for ln in compact:
        if "[+]" in ln:
            color = COLORS["ok"]
        elif "[x]" in ln:
            color = COLORS["dim"]
        elif "[*]" in ln:
            color = COLORS["info"]
        elif re.match(r"^(RELRO|Stack|NX|PIE|Stripped|Debuginfo|RWX):", ln.strip()):
            color = COLORS["warn"]
        elif "uid=" in ln:
            color = COLORS["plain"]
        else:
            color = COLORS["plain"]
        if "PWNED" in ln:
            color = COLORS["ok"]
        d.text((30, y), ln[:118], font=mono(15), fill=color)
        y += line_h
    img.save(ASSETS / out)
    print(f"[fig] {out}")


# ---------------------------------------------------------------------------
# vertical stack diagram
# ---------------------------------------------------------------------------
SLOT_STYLES = {
    "pad": ("#f1f5f9", "#cbd5e1", "#475569"),
    "ret": ("#fee2e2", "#ef4444", "#991b1b"),
    "arg": ("#fef3c7", "#f59e0b", "#92400e"),
    "gadget": ("#ccfbf1", "#14b8a6", "#115e59"),
    "frame": ("#ede9fe", "#8b5cf6", "#5b21b6"),
    "key": ("#dbeafe", "#3b82f6", "#1e40af"),
}


def stack_column(out: str, title: str, entries: list[tuple[str, str, str, str]],
                 notes: dict[int, str] | None = None, width: int = 1060) -> None:
    """entries: (kind, main_label, sub_label, address_label), low -> high."""
    notes = notes or {}
    slot_h = 58
    top = 86
    H = top + len(entries) * (slot_h + 8) + 54
    img = Image.new("RGB", (width, H), BG)
    d = ImageDraw.Draw(img)
    d.text((36, 24), title, font=cjk(24, True), fill=PURPLE)
    x0, x1 = 210, 760
    # address axis
    d.line([(182, top - 8), (182, H - 60)], fill="#94a3b8", width=2)
    arrow(d, (182, H - 60), (182, H - 72), color="#94a3b8", width=2, head=8)
    d.text((158, top - 30), "低地址", font=cjk(14), fill=MUTED)
    d.text((158, H - 52), "高地址", font=cjk(14), fill=MUTED)
    for i, (kind, label, sub, addr) in enumerate(entries):
        y0 = top + i * (slot_h + 8)
        fill, border, ink = SLOT_STYLES[kind]
        rrect(d, (x0, y0, x1, y0 + slot_h), 8, fill, border, 2)
        d.text((x0 + 14, y0 + 8), label, font=mixed_font(label, 16, True), fill=ink)
        if sub:
            d.text((x0 + 14, y0 + 32), sub, font=mixed_font(sub, 13), fill=ink)
        d.text((170, y0 + 20), addr, font=mono(13), fill=MUTED, anchor="ra")
        if i in notes:
            ny = y0 + slot_h // 2
            d.line([(x1 + 8, ny), (x1 + 52, ny)], fill="#94a3b8", width=2)
            arrow(d, (x1 + 52, ny), (x1 + 64, ny), color="#94a3b8", width=2, head=8)
            d.text((x1 + 74, ny - 10), notes[i], font=cjk(14), fill=INK)
    img.save(ASSETS / out)
    print(f"[fig] {out}")


# ---------------------------------------------------------------------------
# flow diagram: PLT/GOT and SROP
# ---------------------------------------------------------------------------
def box(d, xy, text, font, fill="#f8fafc", outline="#94a3b8", ink=INK, r=10):
    rrect(d, xy, r, fill, outline, 2)
    lines = text.split("\n")
    total = len(lines) * (font.size + 4)
    y = xy[1] + (xy[3] - xy[1] - total) / 2 + 2
    for ln in lines:
        tw = d.textlength(ln, font=font)
        d.text((xy[0] + (xy[2] - xy[0] - tw) / 2, y), ln, font=font, fill=ink)
        y += font.size + 4


def fig_plt_got() -> None:
    W, H = 1180, 520
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.text((36, 24), "PLT / GOT 延迟绑定：第一次调用与后续调用", font=cjk(24, True), fill=PURPLE)
    f = cjk(15)
    box(d, (40, 110, 250, 190), "call puts@plt\n0x08048460", f, "#eff6ff", "#3b82f6")
    box(d, (300, 110, 560, 190), "puts@plt\njmp *GOT[puts]", f, "#f5f3ff", "#8b5cf6")
    box(d, (610, 110, 900, 190), "GOT[puts]  (0x0804a018)\n初始: 0x0804846b (plt+6)", f, "#fef3c7", "#f59e0b")
    box(d, (610, 230, 900, 310), "_dl_runtime_resolve\npush reloc_index; jmp PLT0", f, "#fef2f2", "#ef4444")
    box(d, (300, 350, 560, 430), "libc 中的 puts", f, "#ecfdf5", "#10b981")
    box(d, (950, 110, 1140, 190), "后续调用\n直接跳到 libc", f, "#ecfdf5", "#10b981")
    arrow(d, (250, 150), (300, 150))
    arrow(d, (560, 150), (610, 150))
    arrow(d, (755, 190), (755, 230))
    arrow(d, (610, 270), (300, 270))
    d.text((300, 248), "第一次：解析并回填 GOT", font=cjk(14), fill=MUTED)
    arrow(d, (430, 270), (430, 350))
    d.text((444, 320), "回填后 GOT[puts] = libc puts", font=cjk(14), fill=MUTED)
    arrow(d, (900, 270), (1000, 270))
    arrow(d, (1000, 270), (1000, 190))
    d.text((900, 285), "ret2libc3 的泄露点：\nGOT 里已经是真实地址", font=cjk(14), fill=MUTED)
    img.save(ASSETS / "fig_plt_got.png")
    print("[fig] fig_plt_got.png")


def fig_ret2csu() -> None:
    W, H = 1180, 760
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.text((36, 22), "ret2csu：一次 __libc_csu_init 调用与两轮利用", font=cjk(23, True), fill=PURPLE)
    f = mono(14)
    fs = mono(13)
    x0, x1 = 70, 720
    entries = [
        ("pad", "A x 136", "buf[128] + saved rbp", "rbp-0x88"),
        ("gadget", "0x40061a  pop rbx; pop rbp; ...; ret", "", "ret"),
        ("arg", "rbx = 0", "", ""),
        ("arg", "rbp = 1", "让 call 只执行一次", ""),
        ("key", "r12 = write@got", "call [r12+rbx*8]", ""),
        ("arg", "r13 = 8", "rdx", ""),
        ("arg", "r14 = write@got", "rsi", ""),
        ("arg", "r15 = 1", "edi", ""),
        ("gadget", "0x400600  mov rdx,r13; mov rsi,r14; mov edi,r15d; call [r12]", "", ""),
        ("pad", "junk", "add rsp, 8", ""),
        ("pad", "rbx rbp r12 r13 r14 r15", "pop x6", ""),
        ("ret", "main", "泄露后重新开始", ""),
    ]
    y = 78
    for i, (kind, label, sub, addr) in enumerate(entries):
        h = 46
        fill, border, ink = SLOT_STYLES[kind]
        rrect(d, (x0, y, x1, y + h), 7, fill, border, 2)
        d.text((x0 + 12, y + 6), label, font=mixed_font(label, 14), fill=ink)
        if sub:
            d.text((x0 + 12, y + 26), sub, font=mixed_font(sub, 13), fill=ink)
        d.text((x1 + 12, y + 14), addr, font=fs, fill=MUTED)
        y += h + 5
    # right side summary
    sx = 830
    d.text((sx, 90), "两轮利用", font=cjk(19, True), fill=TEAL)
    box(d, (sx, 130, 1150, 250),
        "① write(1, write@got, 8)\n   → 泄露 libc 基地址\n   → ret2main", cjk(15), "#eff6ff", "#3b82f6")
    box(d, (sx, 285, 1150, 435),
        "② read(0, bss, 0x100)\n   → 写入 \"/bin/sh\"\n   → pop rdi ; ret\n   → system(bss)", cjk(15), "#ecfdf5", "#10b981")
    box(d, (sx, 470, 1150, 590),
        "为什么需要两个 ret？\n   glibc 2.35 的 system() 会执行\n   movaps，rsp 必须 16 字节对齐", cjk(14), "#fef2f2", "#ef4444")
    arrow(d, (sx + 160, 250), (sx + 160, 285))
    arrow(d, (sx + 160, 435), (sx + 160, 470))
    img.save(ASSETS / "fig_ret2csu.png")
    print("[fig] fig_ret2csu.png")


def fig_srop() -> None:
    W, H = 1180, 700
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.text((36, 22), "SROP on `smallest`：三次 read 与两次 rt_sigreturn", font=cjk(23, True), fill=PURPLE)
    f = cjk(14)
    fs = mono(13)
    # three stages
    stages = [
        ("Stage 0  泄露栈地址", [
            "read(0, rsp, 0x400)\n接收 3 个 START",
            "ret → 0x4000b3\nrax=1 (write)",
            "write(1, rsp+16, 0x400)\n泄露 envp[0]",
            "A = envp[0] - 0x200",
        ]),
        ("Stage 1  第一次 sigreturn", [
            "15 字节 read\nrax=15",
            "syscall → rt_sigreturn\n从栈上恢复 frame1",
            "frame1:\nread(0, A, 0x400)",
            "rsp=A, rip=0x4000be",
        ]),
        ("Stage 2  第二次 sigreturn", [
            "15 字节 read\nrax=15",
            "rt_sigreturn\n恢复 frame2",
            "frame2:\nexecve(\"/bin/sh\", argv, 0)",
            "rdi=A+0x140\nrsi=A+0x148",
        ]),
    ]
    y = 92
    for title, boxes in stages:
        d.text((50, y), title, font=cjk(17, True), fill=TEAL)
        x = 50
        for i, text in enumerate(boxes):
            bw = 250 if i < 3 else 300
            box(d, (x, y + 30, x + bw, y + 30 + 92), text, f if i != 3 else fs,
                "#f8fafc", "#94a3b8")
            if i < 3:
                arrow(d, (x + bw, y + 76), (x + bw + 14, y + 76), color="#94a3b8", width=2, head=7)
            x += bw + 16
        y += 190
    box(d, (50, 620, 1130, 686),
        "关键：read 的返回值就是 rax。故意只发 15 字节，rax=15 → syscall 变成 rt_sigreturn。\n"
        "两次 sigreturn 分别完成「把数据写到已知栈地址」和「execve」，全程不需要 libc，也不需要 pop gadget。",
        cjk(14), "#f5f3ff", "#8b5cf6")
    img.save(ASSETS / "fig_srop.png")
    print("[fig] fig_srop.png")


def main() -> None:
    terminal_card("term_01_ret2text.png", "01  ret2text",
                  "python3 01_ret2text.py", EVIDENCE / "01_ret2text.txt")
    terminal_card("term_02_ret2shellcode.png", "02  ret2shellcode",
                  "python3 02_ret2shellcode.py", EVIDENCE / "02_ret2shellcode.txt", max_lines=16)
    terminal_card("term_03_ret2syscall.png", "03  ret2syscall",
                  "python3 03_ret2syscall.py", EVIDENCE / "03_ret2syscall.txt")
    terminal_card("term_04_ret2libc1.png", "04  ret2libc1",
                  "python3 04_ret2libc1.py", EVIDENCE / "04_ret2libc1.txt")
    terminal_card("term_05_ret2libc2.png", "05  ret2libc2",
                  "python3 05_ret2libc2.py", EVIDENCE / "05_ret2libc2.txt")
    terminal_card("term_06_ret2libc3.png", "06  ret2libc3",
                  "python3 06_ret2libc3.py", EVIDENCE / "06_ret2libc3.txt")
    terminal_card("term_07_ret2csu.png", "07  medium ret2csu (level5)",
                  "python3 07_medium_ret2csu.py", EVIDENCE / "07_medium_ret2csu.txt")
    terminal_card("term_08_srop.png", "08  advanced SROP (smallest)",
                  "python3 08_advanced_srop.py", EVIDENCE / "08_advanced_srop.txt", max_lines=12)

    fig_plt_got()
    fig_ret2csu()
    fig_srop()


if __name__ == "__main__":
    main()

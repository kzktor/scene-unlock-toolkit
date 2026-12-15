#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scene_adapt.py -- Scene(scene-daemon) 版本适配工具

用途：把一个"未知版本"的 scene-daemon 运行态 dump 分析出授权裁决补丁点，
      生成 patched 镜像 + 常量表（供 repatch.sh 使用），
      从此不必再手工按偏移速查表反汇编。

工作流（真机）：
  1) adb push tools/dump_scene_daemon.sh /data/local/tmp/ && adb shell su -c 'sh /data/local/tmp/dump_scene_daemon.sh'
  2) adb pull /data/local/tmp/scene_dump/<stamp> .
  3) python scene_adapt.py locate <stamp>            # 定位 + 校验
     python scene_adapt.py patch  <stamp> out.bin    # 产出 patched 镜像 + repatch 常量
  4) 用产出的 memfd_patched.bin 替换模块 assets/scene_patch/ 里的同名文件，重装模块即可

子命令：
  info    打印 dump 结构（mappings / 字符串位置 / 镜像尺寸）
  locate  定位三个补丁点（SITE1 nop / SITE2 b / SHELLCODE 区），打印候选与判定依据
  patch   应用补丁，输出镜像 + repatch.sh 常量（-p 可指定候选序号）
"""
import os
import re
import sys
import json
import struct
import hashlib

# ---------------------------------------------------------------- 常量

# 裁决字符串（README「偏移速查表」第 2 步的锚点）
VERDICT_STRINGS = {
    b"invalid\x00": "invalid",
    b"expired\x00": "expired",
    b"not-you\x00": "not-you",
    b"success@": "success@",
}

NOP = 0xD503201F          # nop
B_UNCOND = 0x14000000     # b <imm26>
# 片段字节
CMP_X0_0 = 0xF100001F     # cmp x0, #0 / subs xzr, x0, #0
CMP_X0_0_B = struct.pack("<I", CMP_X0_0)


def be32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def s32(v):
    return v - 0x100000000 if v & 0x80000000 else v


# ---------------------------------------------------------------- ARM64 指令解析

def decode_adrp(w):
    """返回 (rd, imm_pages) 或 None"""
    if (w & 0x9F000000) != 0x90000000:
        return None
    rd = w & 0x1F
    immlo = (w >> 29) & 0x3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    return rd, imm


def decode_add_imm(w):
    """add Xd, Xn, #imm{, lsl #12} -> (rd, rn, imm, shift) / None"""
    if (w & 0xFF800000) != 0x91000000:
        return None
    sh = (w >> 22) & 0x1
    imm12 = (w >> 10) & 0xFFF
    rn = (w >> 5) & 0x1F
    rd = w & 0x1F
    return rd, rn, imm12, sh


def decode_bcond(w):
    """b.cond -> (cond, target_delta)（相对本条指令地址）"""
    if (w & 0xFF000010) != 0x54000000:
        return None
    cond = w & 0xF
    imm19 = (w >> 5) & 0x7FFFF
    if imm19 & (1 << 18):
        imm19 -= (1 << 19)
    return cond, imm19 * 4


def decode_bl(w):
    if (w & 0xFC000000) != 0x94000000:
        return None
    imm26 = w & 0x3FFFFFF
    if imm26 & (1 << 25):
        imm26 -= (1 << 26)
    return imm26 * 4


def fmt(off):
    return "0x%x" % off


# ---------------------------------------------------------------- dump 装载

class Dump(object):
    """scene_dump 目录：maps.txt + map_<idx>.bin + index.tsv(或 meta.json)

    注意：map_files 读出来的是**整个 memfd**，可能比 VMA 窗口大
    （Alpha1: VMA 0x2B2000 / memfd 0x2F2000）。所以两个长度要分开：
      size   = VMA 窗口大小（可执行/可扫描范围）
      data   = 完整 memfd 内容（写回时用它，偏移 0 与 base 对齐）
    """

    def __init__(self, path):
        self.dir = path
        self.maps = []
        self.meta = {}
        mf = os.path.join(path, "meta.json")
        if os.path.exists(mf):
            self.meta = json.load(open(mf, "r", encoding="utf-8"))

        # maps.txt 里的 file offset（index.tsv 不带这一列，旧 dump 也是）
        offsets = {}
        mp0 = os.path.join(path, "maps.txt")
        if os.path.exists(mp0):
            for line in open(mp0, "r", encoding="utf-8", errors="replace"):
                m0 = re.match(r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+([0-9a-f]+)", line.strip())
                if m0:
                    offsets[m0.group(1)] = int(m0.group(4), 16)
        entries = []
        idxf = os.path.join(path, "index.tsv")
        if os.path.exists(idxf):
            for line in open(idxf, "r", encoding="utf-8-sig", errors="replace"):
                parts = line.rstrip("\n").replace("\ufeff", "").split("\t")
                if len(parts) < 4:
                    continue
                entries.append({"start": int(parts[0], 16),
                                "end": int(parts[1], 16),
                                "perms": parts[2],
                                "offset": offsets.get(parts[0], 0),
                                "idx": parts[3],
                                "name": parts[4] if len(parts) > 4 else ""})
        if not entries:
            for line in open(os.path.join(path, "maps.txt"), "r", encoding="utf-8",
                             errors="replace"):
                m = re.match(r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+([0-9a-f]+)\s+\S+\s+\d+\s*(.*)$",
                             line.strip())
                if not m:
                    continue
                entries.append({"start": int(m.group(1), 16), "end": int(m.group(2), 16),
                                "perms": m.group(3), "offset": int(m.group(4), 16),
                                "idx": self.meta.get("map_index", {}).get(
                                    "%x-%x" % (int(m.group(1), 16), int(m.group(2), 16))),
                                "name": m.group(5).strip()})

        for e in entries:
            d = dict(e)
            d["size"] = d["end"] - d["start"]
            d["file"] = None
            if d.get("idx"):
                fp = os.path.join(path, "map_%s.bin" % d["idx"])
                if os.path.exists(fp):
                    d["file"] = fp
                    d["data"] = open(fp, "rb").read()
            self.maps.append(d)

    def text_maps(self):
        return [m for m in self.maps if "x" in m["perms"] and m.get("data")]

    def data_maps(self):
        return [m for m in self.maps if m.get("data")]

    def find_string(self, needle, max_hits=4):
        """在任意已 dump 的 mapping 里找字符串，返回 [(vaddr, mapping, offset_in_data)]
        字符串在文件里的偏移 -> 虚拟地址 = mapping.start + (i - mapping.offset)"""
        res = []
        for m in self.data_maps():
            i = m["data"].find(needle)
            while i >= 0 and len(res) < max_hits:
                res.append((m["start"] + i - m["offset"], m, i))
                i = m["data"].find(needle, i + 1)
        return res


# ---------------------------------------------------------------- 引用扫描

def scan_adrp_refs(buf, base_vaddr, targets, window_slack=0x10):
    """
    扫描 text 镜像里 ADRP+ADD 组合，指向 targets 中的地址。
    返回 {target: [code_vaddr, ...]}
    """
    hits = {t: [] for t in targets}
    tset = set(targets)
    n = len(buf) - 8
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        a = decode_adrp(w)
        if not a:
            continue
        rd, imm = a
        add = decode_add_imm(struct.unpack_from("<I", buf, off + 4)[0])
        if not add:
            continue
        rd2, rn, imm12, sh = add
        if rn != rd:
            continue
        pc = base_vaddr + off
        page = (pc & ~0xFFF) + (imm << 12)
        target = page + (imm12 << (12 if sh else 0))
        if target in tset:
            hits[target].append(pc)
        else:
            for t in tset:
                if abs(target - t) <= window_slack:
                    hits[t].append(pc)
    return hits


def near(addr_list, addr, span=0x600):
    return [a for a in addr_list if abs(a - addr) <= span]


# ---------------------------------------------------------------- 站点定位

def locate_sites(dump, verbose=True):
    """
    返回 dict:
      site1: dict(off, vaddr, orig, target)  # cmp x0,#0 + b.le -> nop
      site2: dict(off, vaddr, orig, target)  # 条件跳转(b.gt) -> b
      cand1/cand2: 全部候选
      strings: {name: vaddr}
      text: 选中的 text mapping
    """
    texts = dump.text_maps()
    if not texts:
        raise SystemExit("[!] dump 里没有可执行 mapping，检查 dump 是否完整")
    text = max(texts, key=lambda m: m["size"])
    full = text["data"]                 # 整个 memfd（写回用）
    buf = full[:text["size"]]           # 只扫描 VMA 窗口
    base = text["start"]
    file_bias = text.get("offset", 0)   # VMA 在 memfd 里的起始偏移（通常 0）
    if file_bias and verbose:
        print("[!] 注意：text mapping 的 file offset = %#x，补丁偏移已按 memfd 相对坐标补偿"
              % file_bias)
    if verbose:
        print("[*] text mapping: %s-%s perms=%s window=%s memfd=%s  (%s)" % (
            fmt(text["start"]), fmt(text["end"]), text["perms"],
            fmt(text["size"]), fmt(len(full)), text["name"]))

    # 1) 裁决字符串地址（可能在别的 mapping 里）
    strmap = {}
    for needle, name in VERDICT_STRINGS.items():
        pos = dump.find_string(needle)
        if pos:
            strmap[name] = pos[0][0]
    if verbose:
        for k, v in strmap.items():
            print("[*] string %-8s @ %s" % (k, fmt(v)))
        if not strmap:
            print("[!] 没找到裁决字符串（dump 可能只抓了 text mapping，"
                  "请用 dump_scene_daemon.sh 全量抓取）")

    refs = {}
    if strmap:
        hits = scan_adrp_refs(buf, base, list(strmap.values()))
        for name, v in strmap.items():
            refs[name] = hits.get(v, [])
            if verbose:
                print("[*] xref %-8s %d 处: %s" % (
                    name, len(refs[name]),
                    " ".join(fmt(x) for x in refs[name][:8])))

    # 1.5) 空闲回收定时器：movz/movk 拼出 120e9(ns) 的那处（Alpha1 = 0x17a7a4）
    timer = None
    for off in range(0, len(buf) - 12, 4):
        w0 = struct.unpack_from('<I', buf, off)[0]
        if (w0 & 0xFFE0001F) != 0xD2800000:
            continue
        rd = w0 & 0x1F
        v = ((w0 >> 5) & 0xFFFF) << (((w0 >> 21) & 3) * 16)
        ok = True
        for k in range(1, 3):
            w = struct.unpack_from('<I', buf, off + 4 * k)[0]
            if (w & 0xFF800000) != 0xF2800000 or (w & 0x1F) != rd:
                ok = False
                break
            v |= ((w >> 5) & 0xFFFF) << (((w >> 21) & 3) * 16)
        if ok and v == 120 * 10 ** 9:
            timer = {'off': off, 'vaddr': base + off}
            break
    if verbose and timer:
        print('[*] 空闲回收定时器(120s) @ %s' % fmt(timer['vaddr']))

    # 1.6) exit_group 系统调用号：movz x8, #94 —— 改成非法号即可让 os.Exit 变 ENOSYS
    exit_site = None
    for off in range(0, len(buf) - 4, 4):
        w = struct.unpack_from('<I', buf, off)[0]
        if (w & 0xFFE0001F) == 0xD2800008 and ((w >> 5) & 0xFFFF) == 94:
            exit_site = {'off': off, 'vaddr': base + off}
            break
    # 1.7) tgkill(x8=131)：abort() 走这条路，一并记录
    sig_sites = []
    for off in range(0, len(buf) - 4, 4):
        w = struct.unpack_from('<I', buf, off)[0]
        if (w & 0xFFE0001F) == 0xD2800008 and ((w >> 5) & 0xFFFF) in (129, 130, 131):
            sig_sites.append({'off': off, 'vaddr': base + off})
    if verbose and sig_sites:
        print('[*] tgkill 系统调用点 %d 处: %s'
              % (len(sig_sites), [fmt(x['vaddr']) for x in sig_sites]))

    if verbose and exit_site:
        print('[*] exit_group 系统调用点 @ %s' % fmt(exit_site['vaddr']))

    # 2) SITE1 候选：bl ; cmp x0,#0 ; b.le
    cand1 = []
    pat = CMP_X0_0_B
    i = buf.find(pat)
    while i >= 0:
        if i >= 4 and i + 8 <= len(buf):
            blw = be32(buf, i - 4)
            bl = decode_bl(blw)
            bc = decode_bcond(be32(buf, i + 4))
            if bl is not None and bc is not None and bc[0] == 0xD:  # LE
                v = base + i
                tgt = v + 4 + bc[1]
                cand1.append({
                    "off": i, "vaddr": v, "bl_target": v - 4 + bl,
                    "le_target": tgt,
                    "orig": struct.pack("<I", CMP_X0_0) + struct.pack("<I", be32(buf, i + 4)),
                })
        i = buf.find(pat, i + 4)

    # 3) SITE2 候选：cmp xN,xM ; b.gt（Success 强制跳转）
    cand2 = []
    for off in range(0, len(buf) - 8, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        bc = decode_bcond(w)
        if not bc or bc[0] != 0xC:  # GT
            continue
        prev = struct.unpack_from("<I", buf, off - 4)[0] if off >= 4 else 0
        # 前一条是 cmp/subs（不严格要求，标记出来即可）
        is_cmp = ((prev & 0x7F000000) == 0x6B000000) or ((prev & 0xFF000000) == 0xF1000000)
        v = base + off
        cand2.append({"off": off, "vaddr": v, "target": v + 4 + bc[1],
                      "prev_is_cmp": is_cmp, "orig": struct.pack("<I", w)})

    # 4) 打分：结构签名（bl 目标函数里有 "条件跳转 -> 双 ret 尾巴"）
    #    + 字符串引用（可选，抓不到 rodata 时退化为纯结构签名）
    def _is_ret(w):
        return w == 0xD65F03C0

    def _has_ret(off, span=0x40):
        for k in range(off, min(off + span, len(buf) - 3), 4):
            if _is_ret(struct.unpack_from("<I", buf, k)[0]):
                return True
        return False

    def _gt_in_func(func_off, span=0x800):
        """在函数体里找"条件跳转 + 两条分支都以 ret 收尾"的结构"""
        out = []
        for k in range(func_off, min(func_off + span, len(buf) - 8), 4):
            bc = decode_bcond(struct.unpack_from("<I", buf, k)[0])
            if not bc or bc[0] != 0xC:
                continue
            tgt = k + 4 + bc[1]
            if 0 <= tgt < len(buf) - 8 and _has_ret(tgt, 0x20) and _has_ret(k + 4, 0x20):
                out.append(k)
        return out

    def score1(c):
        s = 0
        dx = c["bl_target"] - base
        if 0 <= dx < len(buf) - 8:
            s += 1
            gts = _gt_in_func(dx)
            if gts:
                s += 4
                c["gt_sites"] = [base + k for k in gts]
            else:
                c["gt_sites"] = []
        else:
            c["gt_sites"] = []
        for nm, w in (("expired", 2), ("invalid", 1)):
            if refs.get(nm) and (near(refs[nm], c["le_target"], 0x800)
                                 or near(refs[nm], c["vaddr"], 0x800)):
                s += w
        return s

    def score2(c):
        s = 0
        if c["prev_is_cmp"]:
            s += 1
        if refs.get("success@") and near(refs["success@"], c["target"], 0x400):
            s += 3
        if refs.get("success@") and near(refs["success@"], c["vaddr"], 0x400):
            s += 2
        return s

    for c in cand1:
        c["score"] = score1(c)
    for c in cand2:
        c["score"] = score2(c)
    cand1.sort(key=lambda c: -c["score"])
    cand2.sort(key=lambda c: -c["score"])

    # SITE2 优先取「SITE1 的 bl 目标函数内」那个 b.gt（Alpha8/Alpha10 都是这个结构）
    linked2 = []
    if cand1 and cand1[0].get("gt_sites"):
        want = set(cand1[0]["gt_sites"])
        linked2 = [c for c in cand2 if c["vaddr"] in want]
        if linked2:
            cand2 = linked2

    if verbose:
        print("[*] SITE1 候选 %d 个（bl;cmp x0,#0;b.le）:" % len(cand1))
        for c in cand1[:8]:
            print("    %s score=%d  bl->%s  le->%s" % (
                fmt(c["vaddr"]), c["score"], fmt(c["bl_target"]), fmt(c["le_target"])))
        print("[*] SITE2 候选 %d 个（b.gt）%s:" % (
            len(cand2), "（已按 bl 目标函数收敛）" if linked2 else ""))
        for c in cand2[:8]:
            print("    %s score=%d  ->%s prev_cmp=%s" % (
                fmt(c["vaddr"]), c["score"], fmt(c["target"]), c["prev_is_cmp"]))

    return {"text": text, "base": base, "buf": buf, "full": full, "bias": file_bias,
            "strings": strmap, "refs": refs,
            "cand1": cand1, "cand2": cand2, "timer": timer, "exit_site": exit_site, "sig_sites": sig_sites}


# ---------------------------------------------------------------- 补丁

SHELLCODE = bytes.fromhex(
    # dc cvau,x0 ; ic ivau,x0  (x4.. 依次)
    "20083bd7" "20083bd7"  # 占位，实际字节在 build_shellcode() 里生成
)


def build_shellcode():
    """icache 失效 stub：x0..x3 = 待刷新地址，x4=0 为完成标志
       dc cvau,xN ; ic ivau,xN ; dsb ish ; isb ; mov x4,xzr ; b ."""
    words = []
    for r in range(4):
        # dc cvau, xN : 0xd50b7b20 | (N<<5)
        words.append(0xD50B7B20 | r)
        # ic ivau, xN : 0xd50b7520 | (N<<5)
        words.append(0xD50B7520 | r)
    words.append(0xD5033B9F)  # dsb ish
    words.append(0xD5033FDF)  # isb
    words.append(0xAA1F03E4)  # mov x4, xzr
    words.append(0x14000000)  # b .
    return b"".join(struct.pack("<I", w) for w in words)


def build_sleep_patch(secs):
    v = secs * 10 ** 9
    words = [
        0xD2800000 | ((v & 0xFFFF) << 5),
        0xF2A00000 | (((v >> 16) & 0xFFFF) << 5),
        0xF2C00000 | (((v >> 32) & 0xFFFF) << 5),
    ]
    return b''.join(struct.pack('<I', w) for w in words)


def build_verdict_stub(stub_vaddr, ret_vaddr):
    """movz/movk x0 <- 2100-01-01(ms) ; b ret_vaddr"""
    v = 4102444800000
    words = [
        0xD2800000 | ((v & 0xFFFF) << 5) | 0,
        0xF2A00000 | (((v >> 16) & 0xFFFF) << 5) | 0,
        0xF2C00000 | (((v >> 32) & 0xFFFF) << 5) | 0,
    ]
    delta = ret_vaddr - (stub_vaddr + 12)
    assert delta % 4 == 0
    words.append(B_UNCOND | ((delta // 4) & 0x3FFFFFF))
    return b"".join(struct.pack("<I", w) for w in words)


def apply_patch(loc, out_path, pick1=0, pick2=0, sc_off=None):
    buf = bytearray(loc["full"])      # 完整 memfd（偏移 0 == base）
    window = loc["buf"]               # 只扫描/只落在 VMA 窗口内
    base = loc["base"]
    if not loc["cand1"] or not loc["cand2"]:
        raise SystemExit("[!] 找不到补丁点候选，无法生成镜像")
    s1 = loc["cand1"][pick1]
    s2 = loc["cand2"][pick2]

    bias = loc.get("bias", 0)
    # SITE1：cmp x0,#0 ; b.le  ->  cmp 保留，把 b.le 换成 nop
    s1_off = s1["off"] + 4 + bias
    buf[s1_off:s1_off + 4] = struct.pack("<I", NOP)

    # SITE2：b.gt -> b <verdict_stub>
    # 只强跳不改返回值的话，daemon 自己拿到的是"已过期的 token 时间戳"，
    # 会话 TTL 一到就断连（约 2 分钟一次 Unknown error + 数据停更）。
    # 所以跳到一个 stub：x0 = 2100-01-01(ms)，再跳回原成功目标。
    s2_off = s2["off"] + bias

    # SHELLCODE：找映射窗口里最大的一块全零区（≥512B）放 stub
    sc = build_shellcode()
    if sc_off is None:
        sc_off = find_zero_region(window, len(sc) + 64)
        if sc_off is None:
            raise SystemExit("[!] 找不到足够大的零区放 shellcode")
    if (sc_off + bias) + len(sc) + 16 > len(window):
        raise SystemExit("[!] shellcode 落点越界（必须在可执行映射窗口内）")
    sc_off += bias
    buf[sc_off:sc_off + len(sc)] = sc

    # 空闲回收定时器 120s -> 3600s：它一到期就回收连接，App 会误判 daemon 挂了并 killall 重启
    timer_off = None
    tm = loc.get('timer') if os.environ.get('SCENE_PATCH_TIMER') == '1' else None
    if tm:
        timer_off = tm['off'] + bias
        buf[timer_off:timer_off + 12] = build_sleep_patch(3600)

    # SITE2：b.gt -> 无条件 b（保留原目标）。经反编译确认：
    # parse_expiry 成功时返回 time.Now()、失败返回 -1，返回值只是"是否有效"的标记，
    # 上层并不把它当到期时间用——所以只强跳、不改返回值才是正确的补法。
    delta = s2["target"] - (s2["vaddr"] + 4)
    assert delta % 4 == 0
    buf[s2_off:s2_off + 4] = struct.pack("<I", B_UNCOND | ((delta // 4) & 0x3FFFFFF))

    # exit_group 系统调用号 94 -> 0xFFFF（ENOSYS），os.Exit 不再真正退出
    exit_off = None
    es = loc.get('exit_site')
    if es and os.environ.get('SCENE_PATCH_EXIT', '1') == '1':
        exit_off = es['off'] + bias
        w = struct.unpack_from('<I', buf, exit_off)[0]
        assert ((w >> 5) & 0xFFFF) == 94
        w = (w & ~(0xFFFF << 5)) | (0xFFFF << 5)
        buf[exit_off:exit_off + 4] = struct.pack('<I', w)

    sig_offs = []
    if os.environ.get('SCENE_PATCH_SIG', '1') == '1':
        for ss in loc.get('sig_sites') or []:
            o = ss['off'] + bias
            w = struct.unpack_from('<I', buf, o)[0]
            if ((w >> 5) & 0xFFFF) in (129, 130, 131):
                w = (w & ~(0xFFFF << 5)) | (0xFFFF << 5)
                buf[o:o + 4] = struct.pack('<I', w)
                sig_offs.append(o)

    open(out_path, "wb").write(buf)
    info = {
        "imgsz": len(buf),
        "off_sc": sc_off,
        "off_s1": s1_off,
        "off_s2": s2_off,
        "off_timer": timer_off,
        "off_exit": exit_off,
        "off_sig": sig_offs,
        "vaddr_s1": s1["vaddr"] + 4,
        "vaddr_s2": s2["vaddr"],
        "base": base,
        "sha256": hashlib.sha256(bytes(buf)).hexdigest(),
    }
    return info


def find_zero_region(buf, need, prefer_tail=True):
    """找一块长度 ≥ need 的连续零区，返回其 4 字节对齐的起始偏移。

    优先策略（与 Alpha8/Alpha10 人工选点一致）：
      1) 取镜像尾部 25% 区域内、最后一个 ≥need 的零区；
      2) 否则取全图最大的零区（排除从 0 开始的那段，前面是 ELF 头/bss 头部）。
    """
    n = len(buf)
    runs = []
    run_start = None
    run = 0
    for k in range(n):
        if buf[k] == 0:
            if run == 0:
                run_start = k
            run += 1
        else:
            if run >= need:
                runs.append((run, run_start))
            run = 0
    if run >= need:
        runs.append((run, run_start))
    if not runs:
        return None
    tail = [r for r in runs if r[1] > n * 3 // 4]
    if tail:
        _, st = tail[-1]
    else:
        cand = [r for r in runs if r[1] > 0x1000] or runs
        _, st = max(cand, key=lambda r: r[0])
    off = (st + 3) & ~3
    if off + need > n:
        off = (st + 3) & ~3
        if off + need > n:
            return None
    return off


# ---------------------------------------------------------------- CLI

def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 1
    cmd, path = argv[1], argv[2]
    dump = Dump(path)

    if cmd == "info":
        print("[*] dump dir:", path)
        for m in dump.maps:
            print("    %s-%s %-5s off=%s %s" % (
                fmt(m["start"]), fmt(m["end"]), m["perms"],
                fmt(m["offset"]), m["name"]))
        for needle, name in VERDICT_STRINGS.items():
            pos = dump.find_string(needle)
            print("[*] %-8s %s" % (name, fmt(pos[0][0]) if pos else "(not found)"))
        return 0

    if cmd == "locate":
        loc = locate_sites(dump)
        if loc["cand1"]:
            print("\n[=] 建议 SITE1 = %s (orig %s)" % (
                fmt(loc["cand1"][0]["vaddr"]), loc["cand1"][0]["orig"].hex()))
        if loc["cand2"]:
            print("[=] 建议 SITE2 = %s (orig %s)" % (
                fmt(loc["cand2"][0]["vaddr"]), loc["cand2"][0]["orig"].hex()))
        return 0

    if cmd == "patch":
        out = argv[3] if len(argv) > 3 else os.path.join(path, "memfd_patched.bin")
        p1 = int(argv[4]) if len(argv) > 4 else 0
        p2 = int(argv[5]) if len(argv) > 5 else 0
        loc = locate_sites(dump, verbose=False)
        info = apply_patch(loc, out, p1, p2)
        print(json.dumps(info, indent=2))
        print("\n# repatch.sh 常量")
        print("IMGSZ=%d" % info["imgsz"])
        print("OFF_SC=0x%x" % info["off_sc"])
        print("OFF_S1=0x%x" % info["off_s1"])
        print("OFF_S2=0x%x" % info["off_s2"])
        return 0

    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

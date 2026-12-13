#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
selftest.py -- 定位器回归测试

用仓库自带的 Alpha10 参考镜像 (refs/alpha10_memfd_patched.bin) 反推「未打补丁」状态作
fixture，跑一遍 locate -> patch，断言结果与官方基线（README 记录）完全一致：
    SITE1 = 0x1e554c (b.le -> nop)
    SITE2 = 0x1e3b40 (b.gt -> b +20)
    SHELLCODE 落点 = 0x2b8938
且产出的 memfd_patched.bin 与参考镜像逐字节相同。

用法: python selftest.py
"""
import json
import os
import shutil
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scene_adapt as S

ASSET = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "refs", "alpha10_memfd_patched.bin")
BASE = 0x2CA000
EXPECT_S1 = 0x1E554C
EXPECT_S2 = 0x1E3B40
EXPECT_SC = 0x2B8938
FIXTURE = "fixture_alpha10"


def build_fixture():
    d = bytearray(open(ASSET, "rb").read())
    # 还原两处补丁（README 记录的原始字节）
    d[EXPECT_S1:EXPECT_S1 + 4] = bytes.fromhex("ad030054")   # cmp x0,#0 ; b.le
    d[EXPECT_S2:EXPECT_S2 + 4] = bytes.fromhex("ac000054")   # cmp x0,x1 ; b.gt
    # shellcode 区还原成空白（真实干净 dump 里这块是零）
    d[EXPECT_SC:EXPECT_SC + 0x80] = b"\x00" * 0x80

    if os.path.isdir(FIXTURE):
        shutil.rmtree(FIXTURE)
    os.makedirs(FIXTURE)
    open(os.path.join(FIXTURE, "map_0.bin"), "wb").write(bytes(d))
    open(os.path.join(FIXTURE, "maps.txt"), "w").write(
        "%x-%x r-xs 00000000 00:01 1234 /memfd:upx (deleted)\n" % (BASE, BASE + len(d)))
    json.dump({"map_index": {"%x-%x" % (BASE, BASE + len(d)): "0"}},
              open(os.path.join(FIXTURE, "meta.json"), "w"))


def main():
    if not os.path.exists(ASSET):
        print("[!] asset not found:", ASSET)
        return 2
    build_fixture()
    dump = S.Dump(FIXTURE)
    loc = S.locate_sites(dump, verbose=True)
    s1 = loc["cand1"][0]["vaddr"] + 4
    s2 = loc["cand2"][0]["vaddr"]
    ok = True
    if s1 - BASE != EXPECT_S1:
        print("[FAIL] SITE1 %#x != %#x" % (s1 - BASE, EXPECT_S1)); ok = False
    if s2 - BASE != EXPECT_S2:
        print("[FAIL] SITE2 %#x != %#x" % (s2 - BASE, EXPECT_S2)); ok = False

    out = os.path.join(FIXTURE, "out.bin")
    info = S.apply_patch(loc, out)
    if info["off_sc"] != EXPECT_SC:
        print("[FAIL] SHELLCODE %#x != %#x" % (info["off_sc"], EXPECT_SC)); ok = False

    ref = open(ASSET, "rb").read()
    got = open(out, "rb").read()
    if ref != got:
        diff = [i for i in range(min(len(ref), len(got))) if ref[i] != got[i]]
        print("[FAIL] output differs from official asset in %d bytes: %s"
              % (len(diff), [hex(x) for x in diff[:8]]))
        ok = False

    print("")
    print("[%s] selftest: SITE1=%#x SITE2=%#x SC=%#x, byte-identical=%s"
          % ("PASS" if ok else "FAIL", s1 - BASE, s2 - BASE, info["off_sc"], ref == got))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

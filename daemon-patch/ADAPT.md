# 适配新版 Scene（含 N1 2026.12 Alpha1）

适配分两半：**App 侧 hook 表**（静态反编译就能定）和 **daemon 侧补丁点**（只能在真机上 dump 运行态镜像）。

---

## 0. 一图流

```
Scene APK ──jadx──► 找 g()/u()/a()/b()/c() 的混淆类名 ──► 填 MainHook 候选表 ──► 编模块
                                  (App 侧, 纯静态, 已完成)

scene-daemon(运行态) ──dump──► 定位 SITE1/SITE2/SHELLCODE ──► memfd_patched.bin + patch.conf
                    (Daemon 侧, 需真机一次, scene_adapt.py 全自动)
```

---

## 1. App 侧：hook 表怎么定（已为 Alpha1 做完）

锚点（jadx 里按这些字符串找，混淆名每版漂移）：

| 锚点 | 说明 | Alpha1 | Alpha10 | Alpha8 |
|---|---|---|---|---|
| `"success@"` | 裁决解析处，同文件里就有裁决漏斗 | `a.e3.b` | `a.a3.b` | `a.b3.b` |
| `"activate"` + `M(...)` | 裁决漏斗：拼 action="activate" 发 daemon | `a.q40.g(String)` | `a.s10.g` | `a.zz.g` |
| `"basic"` | 工作模式静态字段默认值 + getter | `a.q40.u()` / 字段 `n` | `a.s10.t()` / `l` | `a.zz.t()` / `l` |
| `new d3(lz1.u())` | 授权缓存，`toString()` 的数据源 | `a.dv.a()` | `a.ns.a()` | `a.vq.a()` |
| `"activate_v2_type"` | 状态机档位（perpetual/trial/…） | `a.e3.c()` | `a.a3.c()` | `a.b3.c()` |
| `socket.connect("127.0.0.1", port)` | daemon 客户端（端口配置见 `DaemonConfig`） | `a.q40` | `a.s10` | `a.zz` |
| Toast/对话框辅助 | 弹窗文案过滤点 | `a.lz1` | `a.js1` | `a.js1` |
| 兑换响应分发 `a(X, X, String, ExchangeResponse)` | 服务器拒绝弹窗 | `a.o80` | `a.p50` | `a.p50` |

Alpha1 额外确认到的信息：

- `DaemonConfig`：端口 `14754`，daemon `version=4.1.0`，`buildTime=2026.12.06 14:20`
- `a.q40.g(String)` 的循环：`M("activate", code, 2500ms)`，返回 `"error"` 时 300ms 重试，最多 6s
- 工作模式：`u()` 返回 `r() ? n : "basic"`（`r()` 是 daemon 在线判定，`n` 是模式静态字段）
- 裁决缓存：`dv.a()` → `a()` 内部 `LinkedHashMap` 按 `pro_key_expire_date` 缓存，`d3` 只是子类

改 `MainHook.java` 的 `CAND_*` 表即可，**新版本把新类名放数组第一项**，旧版本自动兜底。

---

## 2. Daemon 侧：抓 dump → 自动定位 → 生成补丁

daemon 是 UPX 魔改壳（尾部 32B 自定义标记 + `UPX!` 魔数被替换），静态解壳走不通，
只能在运行态拿 memfd 镜像。

### 2.1 抓 dump（真机，root）

```bash
adb push daemon-patch/dump_scene_daemon.sh /data/local/tmp/
# 先打开 Scene 主页，让 daemon 起来
adb shell su -c 'sh /data/local/tmp/dump_scene_daemon.sh'
adb pull /data/local/tmp/scene_dump/<stamp> ./scene_dump_alpha1
```

产物：`maps.txt` + `map_<n>.bin`（含 r-x 代码段与 rodata）+ `meta.json`。

### 2.2 定位

```bash
python daemon-patch/scene_adapt.py locate ./scene_dump_alpha1
```

输出会列出：

- 裁决字符串（`invalid` / `expired` / `not-you` / `success@`）的虚拟地址与全部 ADRP+ADD 引用点
- SITE1 候选（`bl ; cmp x0,#0 ; b.le`）按结构签名打分
- SITE2 候选（`b.gt`），并收敛到 **SITE1 的 `bl` 目标函数内**那一个

判据（Alpha8/Alpha10 已验证，selftest 可复现官方基线）：

```
caller:  ldr x0,[sp,#..] ; ldr x1,[sp,#..] ; bl parse_expiry
         cmp x0,#0 ; b.le fail        <- SITE1，改成 nop 让 success 路径接管
parse_expiry:
         ... cmp x0,x1 ; b.gt success <- SITE2，改成无条件 b
         mov x0,#-1 ; ret
success: ret
```

### 2.3 生成

```bash
python daemon-patch/scene_adapt.py patch ./scene_dump_alpha1 out/memfd_patched.bin
```

会打印 repatch 常量：

```
IMGSZ=<镜像字节数>
OFF_SC=<shellcode 落点>
OFF_S1=<SITE1>
OFF_S2=<SITE2>
```

把 `memfd_patched.bin` 覆盖到 `lsposed-module/app/src/main/assets/scene_patch/`，
把上面四行写进同目录的 `patch.conf`，重编模块即可。

> 不想重编模块：直接把两个文件推到手机
> `adb push memfd_patched.bin patch.conf /data/local/tmp/scene_patch/`
> 然后 `adb shell su -c 'sh /data/local/tmp/scene_patch/repatch.sh'`。

### 2.4 自测（换算法改动后必跑）

```bash
python daemon-patch/selftest.py
# [PASS] selftest: SITE1=0x1e554c SITE2=0x1e3b40 SC=0x2b8938, byte-identical=True
```

它用模块里自带的 Alpha10 补丁镜像反推出「干净 dump」，跑完整定位 + 打补丁流程，
断言产出与官方基线**逐字节相同**。

---

## 3. N1 2026.12 Alpha1 现状（2026-12-13 真机适配完成）

| 部分 | 状态 |
|---|---|
| App 侧 hook 表（`a.q40` / `a.dv` / `a.e3` / `a.lz1` / `a.o80`） | ✅ 已适配（module 1.7-alpha1） |
| daemon 补丁点 | ✅ 已定位并写进 `patch.conf` / `assets/scene_patch/memfd_patched.bin` |
| 冷启动自动重打 + 数据通道 | ✅ 真机连续冷启动验证通过 |

Alpha1 实测参数（供对照，换版本不要照抄）：

```
daemon      : version 4.1.0 / build 2026.12.06 14:20
text memfd  : 0x2F2000 = 3088384 B      (Alpha10 是 0x2B9000)
IMGSZ=3088384
OFF_S1=0x20b68c   (cmp x0,#0 ; b.le -> nop)
OFF_S2=0x209c80   (b.gt -> b，函数位于 0x209b50 起的有效期解析)
OFF_SC=0x2f17c8   (icache 失效 shellcode)
```

代码结构与 Alpha10 **逐字节同构**（`f9409be0/f9405be1/97fff933/f100001f/540003ad` 与
`f2c71062/cb020021/f9401be0/eb01001f/540000ac` 两处窗口完全一致），只是整体搬家，
所以定位器的结构签名直接命中，零人工挑选。

### 3.1 关键坑：daemon 的授权是「会话级」，只改 App 侧裁决数据会全空

- daemon 只有在**它自己**判定 activate 成功之后，才给 exec 类 action 返回数据。
- 模块把 App 侧裁决改写成 `success@2100-01-01` 只能让界面进主页 + 显示专业版，
  daemon 那边仍是过期态 → 概览/调节的实时数据全空。
- App 冷启时，activate 往往比"模块释放 3MB 镜像 + ptrace 注入"更早发出，
  于是 daemon 记住的是 expired。
- 解法（已内建）：`DaemonVerdictHook` 在**非主线程**的首次 activate 前等补丁落地
  （`DaemonPatcher.awaitPatch`，上限 6s），实测等待 ≈1.6s，之后 activate 由 daemon
  自己回 `success@<ts>`，会话被授权，数据恢复。
  主线程不做等待（否则白屏/ANR），主线程那一路只靠裁决改写兜底。

---

## 4. N1 2026.12 Alpha6（静态适配，待真机验证）

- App 侧类名映射：`a.u50`（漏斗 g/u/M）、`a.fw`（授权缓存 a）、`a.g3`（状态机 b/c）、`a.l22`（UI X/a/Z/C）、`a.r90`（兑换分发）、`a.fd1.t`（来源判断，Alpha3 是 ob1.v）、`a.gf1.b`（来源缓存）、`a.wm`/`a.an`（进程图标）、`a.kl0/yk0/zk0/fl0/en0/zm0`（6 个悬浮窗）
- daemon 自己从 APK 的 `res/VN` 静态解包（UPX 魔改：删尾部 32B 标记、把被换掉的 `UPX!` 魔数还原后 `upx -d`）即可拿到与运行态 memfd 等价的可执行段，不必真机 dump。
- Alpha6 daemon：版本 4.1.0 / 构建 2026.12.17，text memfd `0x60C000 = 6340608 B`
  - OFF_S1=0x2e1aa4（cmp x0,#0; b.le → nop）
  - OFF_S2=0x2e00a0（b.gt → b）
  - OFF_EXIT=0x14dc04（movz x8,#94 → movz x8,#0xffff）
  - OFF_TIMER=0x2eaa50（expired 分支 b.gt → b）
  - OFF_SIG1=0x2e8494（版本校验 tbz → b，scene-core 期望版本从 "1.4.0" 变为 "4.1.0"）
  - OFF_SC=0x60bbd8（尾部空白零区起始 4 字节对齐）

---

## 5. N1 2026.12 Alpha7（静态适配，待真机验证）

- App 侧类名映射（Alpha6 → Alpha7）：`a.y50`（漏斗 g/u/M/O）、`a.gw`（授权缓存 a）、`a.g3`（状态机）不变、`a.w22`（UI）、`a.v90`（兑换分发）、`a.md1.t()`（来源判断）、`a.pf1`（来源缓存 b）、`a.xm`/`a.bn`（进程图标）、`a.pl0/dl0/el0/kl0/jn0/en0`（6 个悬浮窗）
- daemon：版本 4.1.0，text memfd `0x301000 = 3,149,824 B`；scene-core 版本校验仍为 4.1.0，分支在 0x5242d4
  - OFF_S1=0x2108d4、OFF_S2=0x20eed0、OFF_EXIT=0x7c9d4、OFF_TIMER=0x219890、OFF_SIG1=0x2172d4、OFF_SC=0x10
  - 这次 memfd 尾部没有足够大的零区，SC 放在 memfd 起始的 segment-gap 零区（offset 0x10，vaddr 0x30d000 起，exec 段从 vaddr 0x30db30 才开始）。

---

## 6. N1 2026.12 Alpha8（静态适配，待真机验证）

- App 侧类名映射（Alpha7 → Alpha8）：`a.w50`（漏斗 g/u/M/O）、`a.ew`（授权缓存 a）、`a.g3`（状态机不变）、`a.v22`（UI）、`a.t90`（兑换分发）、`a.gf1.p()`（来源判断；此前是 md1.t()/fd1.t()/ob1.v()/ua1.v()）、`a.mf1`（来源缓存 b）、`a.um`/`a.ym`（进程图标）、`a.ml0/al0/bl0/hl0/gn0/bn0`（6 个悬浮窗）
- daemon：`res/VN` 被替换的 UPX 魔数 `0x085cf93c`（字节 `3cf95c08`），`upx -d` 成功；版本 4.1.0 / 构建 2026.12.25；text memfd `0x60d000 = 6,344,704 B`（单 RX 段 vaddr 0 起，偏移=vaddr）
  - OFF_S1=0x2e1c04、OFF_S2=0x2e0200、OFF_EXIT=0x14dcc4、OFF_TIMER=0x2eabb0、OFF_SIG1=0x2e85f4、OFF_SC=0x60cac0
- Alpha8 APK 新增 `META-INF/xposed/*`（API 101，scope 含 system/launcher），属于 Scene 自身的模块声明，与我们的 legacy 模块无关。

---

## 发布约定（每次适配新 Scene 版本都要做）

1. **先更新模块版本号**：`lsposed-module/app/build.gradle.kts`（versionCode +1、versionName 改为新版本号）、`lsposed-module/build_apk.ps1`（VerCode / VerName / Out 文件名）、`README.md`（当前版本 / versionCode / dist 文件名 / Hook 表标题 / 结论标题）。
2. 版本号与 Scene 版本都写完整，例如 `N1 2026.12 Alpha8`（年份.月份.AlphaN）。
3. 发布用新的 tag（与模块版本号一致，如 `v1.9`），标题 `N1 2026.12 Alpha8 · SceneUnlockLSP v1.9`；不要复用旧 tag 覆盖已发布的版本。
4. 提交与 Release 说明写新提交号和新 APK SHA-256。

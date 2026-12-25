# Scene Unlock Toolkit

**当前版本 v1.9** —— 针对 **Scene（com.omarea.vtools）N1 2026.12 Alpha8** 本地会员激活链路的逆向研究工具包：一个 LSPosed 模块（改写激活裁决 + 自动化 daemon 内存热补丁）+ 一套 ptrace 注入工具链 + 一套**跨版本自动定位**工具。适配 LSPosed 2.2.0（legacy 桥接）、澎湃OS（HyperOS）+ KernelSU 真机环境。

- 模块：`v1.9`（versionCode 108，`dist/SceneUnlockLSP-v1.9.apk`）
- 适配：**N1 2026.12 Alpha8**；候选表保留 N1 2026.12 Alpha7 / N1 2026.12 Alpha6 / N1 2026.12 Alpha3 / N1 2026.12 Alpha1 / N1 2026.10 Alpha10 / N1 2026.09 Alpha8 兜底
- daemon：N1 2026.12 Alpha8 为 4.1.0（构建 2026.12.25），text memfd `0x60d000`（6,344,704 B）

> **装好即用？** 完整安装/激活/排障说明见 **[使用教程 USAGE.md](USAGE.md)**；模块下载见 [Releases](https://github.com/hu847266h/scene-unlock-toolkit/releases/latest)。
>
> **换版本怎么办？** 见 **[适配指南 daemon-patch/ADAPT.md](daemon-patch/ADAPT.md)**：App 侧改 `CAND_*` 候选表，daemon 侧可从 APK 的 `res/VN`（raw/daemon）静态解包后用 `scene_adapt.py` 定位补丁点（旧版本运行态 dump 亦可）。
>
> 模块 hook 表按版本候选表依次尝试（新版本放首位，旧版本保留兜底）；daemon 补丁偏移与版本一一对应，由 `daemon-patch/scene_adapt.py` 自动定位后写进 `patch.conf`。

## 背景

Scene 的会员激活不走纯客户端判定，而是四层链路：

```
ActivityStartSplash（选择运行方式）
        │  跳转被状态机拦截
        ▼
C0060b3  状态机（激活状态决定能否进主页）
        │  读取激活状态
        ▼
C0978zz  daemon 客户端（TCP 127.0.0.1:14754）
        │  activate / exec-shell / get-kernel-prop …
        ▼
scene-daemon  守护进程（UPX 壳，本地授权校验）
```

关键事实（实测）：

- daemon 由 App 通过 `files/up.sh` 拉起，运行态由 UPX stub 解到 `memfd:upx` 匿名映射执行，监听 **TCP 127.0.0.1:14754**（不是报告中写的 8788）。
- 授权校验完全本地，无外联。`activate` 返回 `expired` 时，所有 exec 类 action（`exec-shell` / `dumpsys` / `get-kernel-props` 等）一律返回空 —— 这就是「进了主页但全空」的直接原因。
- LSPosed 2.2.0 **不注入 libxposed API 101 的 dex**，且 legacy 桥接的 `XposedBridge.hookMethod` 返回 `Unhook` 而非 `Object[]`。

因此解锁需要同时做两件事：**App 侧改写裁决**（LSP 模块）+ **daemon 侧打通数据通道**（内存热补丁）。二者缺一不可。

## 方案一：LSP 模块（lsposed-module/）

### 架构

```
app/src/main/java/com/hu/sceneunlock/
  MainHook.java        IXposedHookLoadPackage，5 个功能 hook + 4 个诊断探针
  DaemonPatcher.java   daemon 热补丁自动化（部署 assets → su 执行 repatch.sh）
stubs/                 手写 legacy Xposed 桩（XC_MethodHook / XposedBridge / …）
app/stubs/xposed-stubs.jar   compileOnly 依赖
```

### Hook 表（当前版本 v1.9：N1 2026.12 Alpha8）

MainHook 按 `tryAnyHook` 多候选机制依次尝试，新版本放首位、旧版本保留兜底（混淆名随版本漂移，方法短名与结构只在小版本间保持）。

| 功能 | N1 2026.12 Alpha8 | N1 2026.12 Alpha7 | N1 2026.12 Alpha6 | Hook | 作用 |
|---|---|---|---|---|---|
| 裁决漏斗 | `a.w50.g(String)` | `a.y50.g(String)` | `a.u50.g(String)` | `DaemonVerdictHook` | 改写 daemon 裁决：`expired/invalid` → `success@4102444800000`（2100-01-01） |
| 工作模式闸 | `a.w50.u()`（字段 `n`） | `a.y50.u()` | `a.u50.u()` | `WorkingModeHook` | daemon 在线时强制返回 `root`，并同步写掉模式静态字段 |
| daemon 请求 | `a.w50.M(String,String,Long)` | `a.y50.M` | `a.u50.M` | `MainThreadGuardHook` | 主线程调用移到后台线程（`exec-shell` 除外，走原版阻塞调用） |
| 授权缓存 | `a.ew.a()` | `a.gw.a()` | `a.fw.a()` | `DaemonVerdictHook` | 同上（缓存 toString 的数据源，供状态机读取） |
| 激活状态机 | `a.g3.b(String)` / `c()` | `a.g3` | `a.g3` | `StateModelHook` | 强制 `ActivatedStateModel` 为已激活/永久专业版 |
| UI 辅助 | `a.v22`（`C()/X/a/Z`） | `a.w22` | `a.l22` | 文案过滤 / 偏好读取 | 吞掉 license 失败类 toast/对话框，读取 `random_id2` |
| 兑换分发 | `a.t90.a/4` | `a.v90.a/4` | `a.r90.a/4` | `ExchangeDispatchHook` | 服务器拒绝时不弹盗版提示 |
| 调度来源 / 缓存 | `a.gf1.p()` / `a.mf1.b` | `a.md1.t()` / `a.pf1.b` | `a.fd1.t()` / `a.gf1.b` | 来源判断 | `/data/powercfg.sh` 探测与缓存刷新 |
| 进程图标 | `a.um.q(ProcessInfo)` / `a.ym.a(ProcessInfo)` | `a.xm.q(ProcessInfo)` / `a.bn.a(ProcessInfo)` | `a.wm` / `a.an` | 图标补丁 | 进程管理/CPU 榜应用图标正常 |
| 悬浮窗 | `a.ml0 al0 bl0 hl0 gn0 bn0` | `a.pl0 dl0 el0 kl0 jn0 en0` | `a.kl0 yk0 zk0 fl0 en0 zm0` | 悬浮窗自愈 | 静态 View 已不在窗口时清标记，让原版重挂 |

历史实测：N1 2026.12 Alpha1 的 `DaemonConfig = {port: 14754, version: "4.1.0", buildTime: "2026.12.06 14:20"}`；N1 2026.12 Alpha6 daemon 4.1.0（2026.12.17）；N1 2026.12 Alpha7 daemon 4.1.0（2026.12.20）；N1 2026.12 Alpha8 daemon 4.1.0（2026.12.25）。

### 踩坑记录（LSPosed 2.2.0 + 澎湃OS）

1. **API 101 不可用**：LSPosed 2.2.0 不注入 API 101 dex，`implement IXposedHookLoadPackage`（legacy）才能被加载。`AndroidManifest` 的 `xposedminversion` 必须写 legacy 值。
2. **`hookMethod` 签名**：legacy 桩必须 `public static Unhook hookMethod(Member, XC_MethodHook)`；返回 `Object[]` 会静默失败。且缺 `findAndHookMethod` 变体 → 用 `findClass + getDeclaredMethod + hookMethod` 组合。
3. **首屏点击不跳转**：根因是模块写日志到 `files/` 时 `EACCES`（目录属主不对）。修复：`su -c "chown -R 10449:10449 /data/user/0/com.omarea.vtools/files"`。
4. **daemon 起不来**：`files/up.sh` 需要 toolkit 在 PATH 且 busybox 有 applet 符号链接（`sh install_busybox.sh`）。

## 方案二：scene-daemon 内存热补丁（daemon-patch/）

### 为什么不做文件级补丁

- UPX magic 被改（尾部自定义段表标记），直接 `upx -d` 拒解；需去掉尾部 32B、还原因版本而异的 `UPX!` 魔数后才能 `upx -d`（见下方「静态解包 daemon」）。
- 手工 dump + 重建 ELF 的路线失败：运行态 dump 混入已初始化的脏全局/指针，重建出的 ELF（无论是否打补丁）启动即 100% CPU 死循环、不监听端口。
- `/proc/pid/mem` 写入被澎湃OS 内核 anti-debug 拦截（`EIO`，`setenforce 0` 也无效，无 yama，dmesg 无 AVC）。
- `map_files/` 对 MAP_SHARED memfd 写入**可写**，但只更新内存，**icache 不同步**（回读是新字节、执行还是旧指令）—— 对照实验（改字符串引用 `#0x4b4→#0x4ad`）确认了这一点。

最终方案：**map_files 写补丁字节 + ptrace 注入执行 icache 失效指令**（`dc cvau` / `ic ivau` / `dsb ish`），由内核路径保证一致性。

### 补丁点

**最新：N1 2026.12 Alpha8**（daemon 4.1.0 / 2026.12.25，text memfd `0x60d000` = 6,344,704 B；单 RX 段 vaddr 0 起，memfd 偏移 = vaddr）：

| 项 | memfd 偏移 | 原始字节 | 补丁字节 | 含义 |
|---|---|---|---|---|
| OFF_S1 | `0x2e1c04` | `ad030054` (`b.le`) | `1f2003d5` (`nop`) | SITE1：`cmp x0,#0; b.le` → nop，放行 success 路径 |
| OFF_S2 | `0x2e0200` | `ac000054` (`b.gt`) | `05000014` (`b +0x14`) | SITE2：`b.gt` → 无条件 `b` |
| OFF_EXIT | `0x14dcc4` | `c80b80d2` (`movz x8,#94`) | `e8ff9fd2` (`movz x8,#0xffff`) | exit_group → ENOSYS（防 `os.Exit` 自杀） |
| OFF_TIMER | `0x2eabb0` | `b.gt` | `07000014` (`b +0x1c`) | expired 分支强制走成功路径 |
| OFF_SIG1 | `0x2e85f4` | `84010036` (`tbz w4,#0`) | `1d000014` (`b +0x74`) | scene-core 版本校验（期望 `4.1.0`）失败分支跳过，防 120s 自杀 |
| OFF_SC | `0x60cac0` | exec 段尾部零填充区 | 48B shellcode | icache 失效 stub |
| IMGSZ | 6344704 | - | - | `0x60d000` |

**静态解包 daemon**：APK 的 `res/VN`（`raw/daemon`）是 UPX 改壳 —— 去掉尾部 32 字节，把被替换的 `UPX!` 魔数还原（各版本不同：N1 2026.12 Alpha6 `0x0237b323`、N1 2026.12 Alpha7 `0x48113986`、N1 2026.12 Alpha8 `0x085cf93c`），再 `upx -d` 即得 ELF；运行态 memfd = 零填充 + exec 段（按页对齐）。`scene_adapt.py locate` 可直接喂由解包结果构造的合成 dump。

#### 历史版本参考（N1 2026.09 Alpha8 / N1 2026.10 Alpha10，旧偏移）


| 偏移 | vaddr | 原始字节 | 补丁字节 | 含义 |
|---|---|---|---|---|
**N1 2026.09 Alpha8**（memfd text 0x2AD000 = 2805760 B，memfd 偏移 = vaddr − 0x2CA000）：

| memfd 偏移 | vaddr | 原始字节 | 补丁字节 | 含义 |
|---|---|---|---|---|
| `0x1e562c` | `0x4af62c` | `ad030054` (`b.le`) | `1f2003d5` (`nop`) | Function A：校验剩余时长 ≤0 跳 expired，放行让 success 路径接管 |
| `0x1ee6e4` | `0x4b86e4` | `ec000054` (`b.gt`) | `07000014` (`b +28`) | Function B：强制走 success 分支 |
| `0x1ee6ec` | `0x4b86ec` | `00d01291` (`add x0,x0,#0x4b4`) | `00b41291` (`#0x4ad`) | expired 字符串引用 → invalid（对照实验遗留，兼作兜底） |
| `0x2acf00` | `0x576f00` | 全零（3KB 空白区） | 48B shellcode | icache 失效 stub，`mov x4, xzr; b .` 为完成标志 |

**N1 2026.10 Alpha10**（memfd text 0x2B9000 = 2854912 B；daemon 有 stub + text 两个 memfd 映射，repatch v4 自动选最大 r-xs 段；SITE3 免除——模块侧改写裁决后字符串兜底无意义）：

| memfd 偏移 | 原始字节 | 补丁字节 | 含义 |
|---|---|---|---|
| `0x1e554c` | `ad030054` (`b.le`) | `1f2003d5` (`nop`) | Function A：同上，`bl 0x1e3a10`（有效期解析）后 `cmp x0,#0; b.le` 跳失败路径 |
| `0x1e3b40` | `ac000054` (`b.gt +20`) | `05000014` (`b +20`) | Function B：强制走 success 返回（解析出的时间戳，`success@<ts>`） |
| `0x2b8938` | 全零（1736B 空白区） | 48B shellcode | icache 失效 stub，同 N1 2026.09 Alpha8 |

裁决字符串 vaddr：`invalid=0xc04ad`、`expired=0xc04b4`、`not-you=0xc04bb`、`success@=0xc0fc0`（LOAD1 rodata）。

icache shellcode（keystone 汇编，x0..x3 为待刷新地址）：

```asm
dc cvau, x0 ; ic ivau, x0
dc cvau, x1 ; ic ivau, x1
dc cvau, x2 ; ic ivau, x2
dc cvau, x3 ; ic ivau, x3
dsb ish
isb
mov x4, xzr
b .
```

### mempoke2（ptrace 注入器）

`PTRACE_ATTACH` → `GETREGSET(NT_PRSTATUS)` 保存现场 → `SETREGS` 把 PC 指到 shellcode、x0..x3 传刷新地址 → `PTRACE_CONT` → 轮询 `x4==0` → 恢复现场 → `PTRACE_DETACH` + `SIGCONT`。

- 新版会**逐线程尝试**：主线程可能阻塞在 syscall（PC 改了也不会执行），优先挑 PC 已落在代码段内的空闲线程。
- NDK 25 静态编译产物的 `PT_TLS p_align=8` 会被澎湃OS bionic loader 拒载（`library ... has invalid TLS segment`）—— 二进制补丁把 `p_align` 改成 64 即可（见仓库内说明）。

### repatch.sh

一键重打：自动探测 daemon pid 与 memfd 基址 → 基线 diff 校验（>400 字节差异视为 Scene 更新了 daemon，中止防写坏）→ 全量覆写补丁快照 → 逐线程 ptrace 注入刷新 icache → `SIGCONT` 恢复 → 检查 14754。

## 自动化：DaemonPatcher

模块内置自动化，正常使用**无需手动敲命令**：

- 触发 ①：宿主 `Application.attach` 后启动 worker，最多等 60s 到 daemon 被拉起；
- 触发 ②：`DaemonVerdictHook` 观察到 `expired/invalid`（说明 daemon 换了新进程没补丁）；
- 两次触发共享 60s 冷却 + 单飞锁，幂等；工具三件套从 APK `assets/scene_patch/` 释放到 `/data/local/tmp/scene_patch/` 后经 `su` 执行。

## 使用

```bash
# 0) 前置：KernelSU/root、LSPosed 2.2.0（legacy 桥接可用）、无线调试或 USB
# 1) 修复 files 目录属主（首屏 EACCES 时）
adb shell "su -c 'chown -R 10449:10449 /data/user/0/com.omarea.vtools/files'"
# 2) 构建 APK（stubs 先编 jar，或直接 assemble）
./gradlew :app:assembleRelease
# 3) 安装并在 LSPosed 勾选模块 + 作用域 com.omarea.vtools，重启系统界面
adb install -r app/build/outputs/apk/release/app-release.apk
# 4) 打开 Scene → 激活流程自动完成；daemon 重启后模块会自动重打补丁

# 手动重打（模块自动化异常时的兜底）
adb shell "su -c 'sh /data/local/tmp/scene_patch/repatch.sh'"
```

## 偏移速查表（自动定位，推荐）

`daemon-patch/scene_adapt.py` 把下面这套人工流程做成了自动化，换版本只需：

```bash
# 1) 真机抓运行态 dump（Scene 主页打开、daemon 在跑）
adb shell su -c 'sh /data/local/tmp/dump_scene_daemon.sh'
adb pull /data/local/tmp/scene_dump/<stamp> ./scene_dump

# 2) 自动定位 + 生成补丁镜像与常量
python daemon-patch/scene_adapt.py locate ./scene_dump
python daemon-patch/scene_adapt.py patch  ./scene_dump out/memfd_patched.bin

# 3) 回归自测（应输出 byte-identical=True）
python daemon-patch/selftest.py
```

定位判据（N1 2026.09 Alpha8 / N1 2026.10 Alpha10 实测结构，selftest 可复现）：

```
caller:      ldr/ldr/bl parse_expiry
             cmp x0,#0 ; b.le fail         <- SITE1：b.le 改 nop
parse_expiry: cmp x0,x1 ; b.gt success     <- SITE2：b.gt 改无条件 b
             mov x0,#-1 ; ret
success:      ret
```

辅助判据：裁决字符串 `invalid=0xc04ad / expired=0xc04b4 / not-you=0xc04bb / success@=0xc0fc0`
（LOAD1 rodata）的 ADRP+ADD 引用点，dump 抓到 rodata 时会一并打印。

### 人工速查表（算法失效时的兜底）

1. `ps -A | grep scene-daemon` 找 pid，`SIGSTOP` 后 `cat /proc/pid/map_files/<memfd区间> > dump.bin` 拿干净 text（N1 2026.09 Alpha8 为 0x2AD000、N1 2026.10 Alpha10 为 0x2B9000，延迟 ≤60ms 防止调度写脏页）。**注意 N1 2026.10 Alpha10 起 daemon 有 stub（8KB）+ text（2.9MB）两个 r-xs memfd 映射，必须选最大的那段**。
2. 在 dump 里 `find "expired\x00"` 等裁决字符串 → 得到 vaddr（全 dump 坐标 − LOAD 偏移）。
3. 扫描 text 段 ADRP+ADD 对引用这些字符串的代码（`scene_adapt.py` 已实现，可直接复用）。
4. 用 capstone 读出裁决分支（`cmp x0,#0` + `b.le/b.gt`）与 `add x0,x0,#imm` 字符串引用，即可填出上表 4 个偏移。
5. memfd 偏移 = vaddr − 0x2CA000（LOAD2 的 vaddr/文件差，从 program header 算）。

## 结论与已知限制（截至 v1.9 / N1 2026.12 Alpha8）

- **解锁要两半**：授权校验在本地；App 侧只展示裁决，daemon 侧是会话级授权，决定 exec 类 action 有没有数据。所以必须 App 侧改裁决 + daemon 侧内存补丁同时做。
- **daemon 授权是会话级的**：只改写 App 侧裁决，界面会显示专业版但实时数据全空。模块在非主线程的首次 `activate` 前会等补丁落地（上限 6s），保证 daemon 自己回 `success`；主线程那一路不等，只做裁决兜底。
- **「应用内调整模式」与「悬浮窗快捷面板」不同步不是模块缺陷**：正版里两者读写两套不同偏好 —— 应用内「调节」页「全局默认」用 `powercfg["*"]`（写后发 `scheduler-refresh custom-cache`），悬浮窗快捷面板用 `powercfg[当前场景应用]`（切换时发 daemon `mode-switch`）；两处没有同步代码、分别持久化。曾尝试 hook 联动，验证无效后回滚（`0951ae9` 之后的提交不含该改动）。
- **升级 App 时 daemon 替换**：App 发现内置 daemon 不一致时只写 `files/scene-daemon-bak`，正版 `up.sh` 启动时会 `mv -f scene-daemon-bak scene-daemon`。模块直接 `nohup scene-daemon` 绕过 up.sh，因此 `DaemonPatcher` 自己补了 `promoteDaemonBakIfNeeded()`（启动 + watchdog），否则升级后一直跑旧 daemon、补丁点对不上。
- **附加功能里的品牌专属页（MIUI 专属、高通/骁龙专属等）依赖 `visible="run ..."`**：该表达式经 daemon 的 `exec-shell` 执行，脚本里的 `run` 是 `<files>/toolkit/run`，所以 daemon 的 PATH 必须含 `<files>/toolkit`（正版 `up.sh` 会加）。模块自启 daemon 时补了同样的 PATH，并让 `exec-shell` 不走主线程 300ms 截断。
- **daemon 每次重启（App 冷启/重启手机）补丁失效**，模块自动化会重打；失败时用手动命令兜底。
- **版本漂移**：Scene 更新 daemon 二进制后偏移漂移，repatch 会以 `IMGSZ unexpected` 或基线校验拒绝执行（不会写坏内存）；按 [ADAPT.md](daemon-patch/ADAPT.md) 重新定位生成新镜像与 `patch.conf`。
- 裁决显示 `success@-1` 属预期（Function A 的返回值未伪造时间戳，由模块侧改写为 2100-01-01）。

## 目录结构

```
lsposed-module/     LSP 模块源码（含 legacy Xposed 桩、内嵌补丁资产）
  build_apk.ps1     不用 Gradle 的打包脚本（javac + d8 + aapt2 + apksigner）
  dist/             打包产物
daemon-patch/       mempoke2.c（ptrace 注入器源码）+ repatch.sh
  scene_adapt.py    跨版本自动定位 / 打补丁 / 生成常量（locate|patch|info）
  dump_scene_daemon.sh  真机运行态 dump 采集
  selftest.py       定位器回归测试（复现 N1 2026.10 Alpha10 官方基线，逐字节比对）
  ADAPT.md          适配新版 Scene 的完整流程
LICENSE             MIT
```

## License

MIT

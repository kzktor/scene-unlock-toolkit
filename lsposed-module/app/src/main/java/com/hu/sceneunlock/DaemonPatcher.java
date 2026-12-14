package com.hu.sceneunlock;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * scene-daemon 内存热补丁自动化。
 *
 * 背景：Scene 的本地授权校验在守护进程 scene-daemon 内（UPX 壳，arm64 PIE）。
 * 校验函数共 3 处分支决定 activate 裁决与 exec 类 action 是否返回数据。
 * 本类在宿主（Scene）进程内借助宿主自身已授权的 root 通道（su），对运行中的
 * daemon 做 MAP_SHARED memfd 写补丁 + ptrace 注入刷新 icache：
 *
 *   memfd 0x1e562c  b.le -> nop        (Function A 授权分支放行)
 *   memfd 0x1ee6e4  b.gt -> b          (Function B 强制走 success 路径)
 *   memfd 0x1ee6ec  ADD #0x4b4 -> #0x4ad (expired -> invalid 兜底)
 *
 * 工具链三个文件打进模块 APK assets/scene_patch/：
 *   memfd_patched.bin  已补丁 daemon 代码段全量快照 (0x2AD000, Scene N1 Alpha8)
 *   mempoke2           静态 ptrace 注入器 (arm64, TLS 对齐已修复)
 *   repatch.sh         一键重打脚本 (自动探测 pid/基址, 逐线程注入, 版本 diff 校验)
 *
 * 触发时机：
 *   1. Application.attach 后启动 worker，最多等 60s 直到 daemon 被拉起
 *   2. DaemonVerdictHook 观察到 expired/invalid 裁决时（daemon 换新进程未打补丁）
 * 两次触发共享 60s 冷却与单飞锁，幂等可反复执行。
 */
public final class DaemonPatcher {

    private static final String TAG = "SceneUnlock";
    private static final String ASSET_DIR = "assets/scene_patch/";
    private static final String[] ASSETS = {"repatch.sh", "mempoke2", "memfd_patched.bin", "patch.conf", "notexit"};
    private static final String PATCH_DIR = "/data/local/tmp/scene_patch";
    private static final long COOLDOWN_MS = 2_000L;

    private static final AtomicBoolean sBusy = new AtomicBoolean(false);
    private static volatile long sLastAttempt = 0L;
    private static volatile Context sContext;
    private static volatile String sApkPath;
    /** 最近一次成功打补丁的 daemon pid（看门狗据此判断 daemon 是否换新） */
    private static volatile String sPatchedPid = null;

    private DaemonPatcher() {
    }

    /** Application.attach 时回调（主进程） */
    public static void onAttach(Context ctx) {
        if (sContext == null) {
            sContext = ctx;
            // App 启动时 daemon 往往还没 listen，头几个请求失败就会弹 "Unknown error"。
            // 这里先主动把 daemon 拉起来（已在跑则什么都不做）。
            new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        if (execSu("pgrep -o scene-daemon", 5) == null) {
                            log("pre-start: daemon not running -> exec");
                            startDaemonDirect();
                        }
                    } catch (Throwable t) {
                        log("pre-start failed: " + t);
                    }
                }
            }, "SceneUnlock-PreStart").start();
            startWorker();
            startWatchdog();
            applyBackgroundExemption();
            startRenewThread();
        }
    }

    /** App 启动后数秒内才会拉起 daemon，轮询等待（一次性） */
    private static void startWorker() {
        Thread w = new Thread(new Runnable() {
            @Override
            public void run() {
                for (int i = 0; i < 30; i++) {
                    if (isDaemonRunning()) {
                        requestPatch("worker: daemon detected");
                        return;
                    }
                    try {
                        Thread.sleep(2000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                log("worker: daemon not seen in 60s, idle");
            }
        }, "SceneUnlock-PatchWorker");
        w.setDaemon(true);
        w.start();
    }

    /**
     * 看门狗：每 30s 核对 daemon pid，变化即重打。
     * 存在意义：verdict 触发（触发②）只在 App 发 activate 消息时出现——App 常驻主页后
     * 只轮询数据不再 activate；若 daemon 死重启恰好撞上补丁请求 busy/冷却被丢弃，
     * daemon 将一直裸奔（exec 类 action 返回空 → 概览/功能瘫痪），直到用户强停 App。
     * pid 对比不依赖任何 verdict，30s 内必然收敛。
     */
    private static void startWatchdog() {
        Thread w = new Thread(new Runnable() {
            @Override
            public void run() {
                while (true) {
                    try {
                        Thread.sleep(2_000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        String cachedPid0 = getPidCached();
                        if (cachedPid0 == null) {
                            // daemon 不在了（被 kill / 启动失败）：自己直接起二进制。
                            // 不走 up.sh —— 里面有 am start，会把界面重新拉起、看着像闪一下。
                            // 测试：不再由模块主动起 daemon（怀疑它会起出第二个实例顶掉老实例）
                            sMissRounds = 0;
                            continue;
                        }
                        sMissRounds = 0;
                        String pid = cachedPid0;
                        if (pid == null) {
                            continue;
                        }
                        pid = pid.trim();
                        if (!pid.matches("\\d+")) {
                            continue;
                        }
                        // 只在"数据确实停了"时才续会话。
                        // 固定 60s 无条件 re-activate 会主动关/开 socket，
                        // 反而制造每 60s 一次的数据空窗，得不偿失。
                        applyBackgroundExemption();
                        long now2 = System.currentTimeMillis();
                        long lastOk = MainHook.getLastOkMillis();
                        // 每 60 秒重申一次激活：daemon 的授权是"会话级"的，
                        // 掉权时不会报错，只是把每核频率/负载这些字段回成 0，
                        // 界面看起来像"数据不全/卡住"。
                        if (now2 - sLastHeartbeat > 60_000L) {
                            sLastHeartbeat = now2;
                            log("keepalive: data stale " + ((now2 - lastOk) / 1000)
                                    + "s -> re-activate");
                            MainHook.clearLicenseCache();
                            MainHook.reactivate();
                        }
                        if (!pid.equals(sPatchedPid)) {
                            sLastAttempt = 0L;   // 换进程了，跳过冷却立刻补
                            requestPatch("watchdog: daemon pid "
                                    + (sPatchedPid == null ? "(none)" : sPatchedPid)
                                    + " -> " + pid);
                        }
                    } catch (Throwable t) {
                        log("watchdog round failed: " + t);
                    }
                }
            }
        }, "SceneUnlock-Watchdog");
        w.setDaemon(true);
        w.start();
    }

    /** DaemonVerdictHook 观察到未打补丁的裁决时回调 */
    public static void onVerdict(String verdict) {
        if ("expired".equals(verdict) || "invalid".equals(verdict) || "not-you".equals(verdict)) {
            requestPatch("verdict=" + verdict);
        }
    }

    /** 当前进程是否已经成功给活着的 daemon 打过补丁 */
    public static boolean isPatched() {
        return sPatchedPid != null;
    }

    private static volatile long sAliveCheckAt = 0L;
    private static volatile boolean sAliveCached = false;

    /** daemon 是否活着（pgrep，3s 缓存）。注意不能用"连 14754"判断：
     *  daemon 空闲态本来就不监听端口，会误判死亡。 */
    private static volatile String sMarkerPid = null;
    private static volatile long sMarkerAt = 0L;

    /** 读"已打补丁的 daemon pid"标记文件（任何进程都能读，用于跨进程抑制重启） */
    private static String markerPid() {
        if (System.currentTimeMillis() - sMarkerAt < 2000L) {
            return sMarkerPid;
        }
        sMarkerAt = System.currentTimeMillis();
        try {
            Context c = ensureContext();
            if (c == null) {
                return sMarkerPid;
            }
            java.io.File f = new java.io.File(c.getCacheDir(), "sp/patched.pid");
            if (!f.exists()) {
                sMarkerPid = null;
                return null;
            }
            java.io.BufferedReader r = new java.io.BufferedReader(new java.io.FileReader(f));
            try {
                sMarkerPid = r.readLine();
            } finally {
                r.close();
            }
        } catch (Throwable t) {
            sMarkerPid = null;
        }
        return sMarkerPid;
    }

    private static void writeMarker(String pid) {
        try {
            Context c = ensureContext();
            if (c == null) {
                return;
            }
            java.io.File dir = new java.io.File(c.getCacheDir(), "sp");
            dir.mkdirs();
            java.io.FileWriter w = new java.io.FileWriter(new java.io.File(dir, "patched.pid"));
            try {
                w.write(pid == null ? "" : pid);
            } finally {
                w.close();
            }
            sMarkerPid = pid;
            sMarkerAt = System.currentTimeMillis();
        } catch (Throwable t) {
            log("writeMarker failed: " + t);
        }
    }

    public static boolean isDaemonAliveFast() {
        long now = System.currentTimeMillis();
        if (now - sFastAt < 10_000L) {
            return sFastAlive;
        }
        // 注意：不能靠端口判活——daemon 空闲时不 listen（repatch 会打印 "14754 not listening"）。
        // 用 pgrep，但缓存 10 秒，su 从 30 次/分降到 6 次/分。
        String out = execSu("pgrep -o scene-daemon", 5);
        sFastAlive = out != null && out.trim().matches("\\d+");
        sFastAt = now;
        return sFastAlive;
    }

        /** 只读缓存值，不 fork su（给 O() 钩子用，避免主线程卡顿） */
    public static boolean isDaemonAliveCached() {
        return sFastAlive;
    }

    private static volatile long sFastAt = 0L;
    private static volatile boolean sFastAlive = false;

    /**
     * daemon 是否还活着（5s 缓存，避免高频 su）。
     * 用途：拦截 App 的"重启 daemon"动作——它每两分钟就会 killall + 重新拉起一次，
     * 而 daemon 的授权是会话级的，一重启数据通道就断，界面停在 Unknown error。
     */
    public static boolean isDaemonAlive() {
        long now = System.currentTimeMillis();
        if (now - sAliveCheckAt < 5000L) {
            return sAliveCached;
        }
        String out = execSu("pgrep -o scene-daemon", 5);
        sAliveCached = out != null && out.trim().matches("\\d+");
        sAliveCheckAt = now;
        return sAliveCached;
    }

    /** App 调 O(boolean) 拉起 daemon 时，若当前 daemon 活着且已打补丁就直接返回成功 */
    public static boolean shouldSkipRestart() {
        // KeepAliveService（另一个进程）会周期性调 O() → killall + 重开 daemon，
        // 把会话授权打断（Unknown error + 数据停更）。那个进程里 sPatchedPid 是空的，
        // 所以这里用标记文件跨进程判断"当前 daemon 已经被补过"。
        try {
            String live = execSu("pgrep -o scene-daemon", 5);
            if (live == null || !live.trim().matches("\\d+")) {
                return false;               // 真没 daemon → 让它去启动
            }
            String mk = markerPid();
            boolean same = mk != null && mk.trim().equals(live.trim());
            if (!same) {
                return false;               // daemon 换了（新进程还没补）
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * 阻塞等待补丁落地（供裁决漏斗"首次 activate 前先等补丁"用）。
     * 期间会主动发起一次补丁请求；超时返回。
     */
    public static void awaitPatch(long timeoutMs) {
        if (sPatchedPid != null) {
            return;
        }
        requestPatch("gate: pre-activate");
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (sPatchedPid != null) {
                return;
            }
            try {
                Thread.sleep(100L);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    /** 实验开关：true=正常打补丁；false=只观察 daemon 生命周期 */
    public static volatile boolean ENABLED = true;

    public static void requestPatch(String why) {
        if (!ENABLED) {
            log("patch skipped (ENABLED=false): " + why);
            return;
        }
        if (sBusy.get()) {
            log("patch request ignored (busy): " + why);
            return;
        }
        long now = System.currentTimeMillis();
        if (sLastAttempt != 0 && now - sLastAttempt < COOLDOWN_MS) {
            log("patch request ignored (cooldown): " + why);
            return;
        }
        if (ensureContext() == null) {
            // Context 未就绪不消耗冷却，Application.attach 后 worker 会重试
            log("patch deferred (no context yet): " + why);
            return;
        }
        sLastAttempt = now;
        if (!sBusy.compareAndSet(false, true)) {
            return;
        }
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    patchNow();
                } catch (Throwable t) {
                    log("patch FAILED: " + t);
                } finally {
                    sBusy.set(false);
                }
            }
        }, "SceneUnlock-Patch");
        t.start();
    }

    /** sContext 未就绪时用 ActivityThread.currentApplication() 兜底 */
    private static Context ensureContext() {
        if (sContext != null) {
            return sContext;
        }
        try {
            Object ctx = Class.forName("android.app.ActivityThread")
                    .getMethod("currentApplication").invoke(null);
            if (ctx instanceof Context) {
                sContext = (Context) ctx;
                log("context resolved via ActivityThread");
            }
        } catch (Throwable t) {
            log("context fallback failed: " + t);
        }
        return sContext;
    }

    private static void patchNow() throws Exception {
        if (System.currentTimeMillis() < sCooldownUntil) {
            return;                       // 冷却中，别再来
        }
        Context ctx = ensureContext();
        if (ctx == null) {
            log("patch aborted: no context");
            return;
        }
        if (!isDaemonRunning()) {
            log("patch: daemon not running, skip");
            return;
        }
        File cache = extractAssets(ctx);
        if (cache == null) {
            log("patch: asset extraction failed");
            return;
        }
        String cmd = "mkdir -p " + PATCH_DIR
                + " && cp -f " + cache.getAbsolutePath() + "/* " + PATCH_DIR + "/"
                + " && chmod 700 " + PATCH_DIR + "/mempoke2 " + PATCH_DIR + "/notexit"
                + " && sh " + PATCH_DIR + "/repatch.sh 2>&1";
        String pidOut = execSu("pgrep -o scene-daemon", 5);
        String out = execSu(cmd, 60);
        log("repatch output:\n" + (out == null ? "(no output)" : out.trim()));
        if (out != null && out.contains("patch applied")) {
            sPatchedPid = pidOut != null && pidOut.trim().matches("\\d+")
                    ? pidOut.trim() : null;
            log("patched daemon pid=" + sPatchedPid);
            writeMarker(sPatchedPid);
            sCooldownUntil = 0L;
            sLastFailReason = null;
            // daemon 的授权是会话级的：补丁打完后必须让 App 重新 activate 一次，
            // 否则 daemon 侧仍是过期态，界面会弹 Unknown error、数据再也不刷新。
            MainHook.clearLicenseCache();
            MainHook.reactivate();
            MainHook.refreshScheduler();   // 补丁就绪后重新应用一次调度
        } else if (out != null && out.contains("differs from patch baseline")) {
            log("daemon binary changed, repatch aborted (offsets need relocation)");
            sCooldownUntil = System.currentTimeMillis() + 60_000L;
        } else if (out != null && out.contains("memfd code mapping not found")) {
            // daemon 刚起来、UPX 还没把代码 memfd 映射出来：等它一下，别连着刷
            String reason = "memfd-not-ready";
            if (!reason.equals(sLastFailReason)) {
                sLastFailReason = reason;
                log("repatch: daemon not unpacked yet (memfd missing) -> backoff 15s");
            }
            sCooldownUntil = System.currentTimeMillis() + 15_000L;
        } else {
            String reason = out == null ? "null-output" : out.trim();
            if (!reason.equals(sLastFailReason)) {
                sLastFailReason = reason;
                log("repatch failed: " + reason);
            }
            sCooldownUntil = System.currentTimeMillis() + 15_000L;
        }
    }

    /**
     * 独立的续期线程：每 60 秒重申一次激活 + 后台豁免。
     * 不能塞在看门狗的分支里（实测那条路径可能被 continue 跳过，导致从来没有续期）。
     */
    private static volatile boolean sRenewStarted = false;

    private static void startRenewThread() {
        if (sRenewStarted) {
            return;
        }
        sRenewStarted = true;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                for (;;) {
                    try {
                        Thread.sleep(20_000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        applyBackgroundExemption();
                        long lastOk = MainHook.getLastOkMillis();
                        long idle = lastOk == 0 ? -1 : (System.currentTimeMillis() - lastOk) / 1000;
                        // 每 60 秒刷新一次 daemon 会话（不清 App 缓存），
                        // 否则会话过期后每核频率/负载会被 daemon 裁掉（悬浮窗少几行）
                        if (System.currentTimeMillis() - sLastSessionRefresh > 60_000L) {
                            sLastSessionRefresh = System.currentTimeMillis();
                            MainHook.refreshSession();
                        }
                        // 原版在有数据时会持续往来；这里无论是否活跃都保持一次 ping，
                        // 避免 daemon 把连接判成空闲关掉（原版不会触发重启的原因）。
                        try { MainHook.pingDaemon(); } catch (Throwable ignored) { }
                        if (idle >= 0 && idle < 90) {
                            continue;
                        }
                        log("renew: data idle " + idle + "s -> keepalive only");
                    } catch (Throwable t2) {
                        log("renew failed: " + t2);
                    }
                }
            }
        }, "SceneUnlock-Renew");
        t.setDaemon(true);
        t.start();
        log("renew thread started");
    }

    /**
     * 后台豁免：悬浮窗在后台刷新数据时，HyperOS 会把 Scene 冻结 / 限制后台运行，
     * 表现就是"后台时悬浮窗数字停住，切回前台立刻恢复"。
     * 这里用 su 把 Scene 加进电池优化白名单、放开后台运行 appop、并把 standby bucket 提到 active。
     * 每 5 分钟重申一次（系统会自己把 bucket 降回来）。
     */
    private static volatile long sLastExempt = 0L;
    private static volatile long sLastSessionRefresh = 0L;
    /** repatch 失败后的冷却时间：避免每 2 秒猛冲（实测 4 分钟 166 次 su） */
    private static volatile long sCooldownUntil = 0L;
    private static volatile String sLastFailReason = null;

    private static void applyBackgroundExemption() {
        long now = System.currentTimeMillis();
        if (now - sLastExempt < 300_000L) {
            return;
        }
        sLastExempt = now;
        String cmd = "dumpsys deviceidle whitelist +com.omarea.vtools >/dev/null 2>&1; "
                + "cmd appops set com.omarea.vtools RUN_IN_BACKGROUND allow >/dev/null 2>&1; "
                + "cmd appops set com.omarea.vtools RUN_ANY_IN_BACKGROUND allow >/dev/null 2>&1; "
                + "am set-standby-bucket com.omarea.vtools active >/dev/null 2>&1; "
                + "echo exemption-applied";
        String out = execSu(cmd, 15);
        log("background exemption: " + (out == null ? "(null)" : out.trim()));
    }

    private static volatile String sCachedPid = null;
    private static volatile long sCachedPidAt = 0L;

    /** pid 缓存 5 秒：看门狗每 2 秒一轮，没必要每轮都 fork 一个 su 去 pgrep */
    private static String getPidCached() {
        long now = System.currentTimeMillis();
        if (sCachedPid != null && now - sCachedPidAt < 5_000L) {
            return sCachedPid;
        }
        String out = execSu("pgrep -o scene-daemon", 5);
        if (out != null && out.trim().matches("\\d+")) {
            sCachedPid = out.trim();
        } else {
            sCachedPid = null;
        }
        sCachedPidAt = now;
        // 顺手刷新"是否活着"的缓存，供 O() 钩子零成本读取
        sFastAlive = sCachedPid != null;
        sFastAt = now;
        return sCachedPid;
    }

    /** 端口探活：连得上 14754 就认为 daemon 活着（不需要 root，也不 fork su） */
    private static boolean portAlive() {
        java.net.Socket so = null;
        try {
            so = new java.net.Socket();
            so.connect(new java.net.InetSocketAddress("127.0.0.1", 14754), 300);
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            try {
                if (so != null) {
                    so.close();
                }
            } catch (Throwable ignored) {
            }
        }
    }

    /** 是否真的需要 pid：只有"该打补丁"的时候才去 pgrep */
    private static boolean shouldCheckPid() {
        if (!portAlive()) {
            return false;
        }
        if (sPatchedPid == null) {
            return true;                       // 还没打过
        }
        long now = System.currentTimeMillis();
        return now - sLastPidCheck > 60_000L;  // 每分钟确认一次 pid 是否换了
    }

    private static volatile long sLastPidCheck = 0L;

    /** 直接执行 /data/local/tmp/scene-daemon（App 的 up.sh 早就把它准备好了） */
    private static void startDaemonDirect() {
        log("daemon missing -> exec /data/local/tmp/scene-daemon");
        String out = execSu("cd /data/local/tmp && (export port=14754; "
                + "nohup ./scene-daemon >/dev/null 2>&1 &) ; sleep 1; pgrep -o scene-daemon", 20);
        log("started: " + (out == null ? "(no output)" : out.trim()));
        sPatchedPid = null;
        writeMarker(null);
        sLastAttempt = 0L;
        requestPatch("watchdog: daemon started directly");
    }

    /** 从模块 APK 释放 assets/scene_patch/* 到宿主 cacheDir/sp/ */
    private static File extractAssets(Context ctx) throws Exception {
        String apk = findModuleApk();
        if (apk == null) {
            log("extract: module apk path not found");
            return null;
        }
        File outDir = new File(ctx.getCacheDir(), "sp");
        outDir.mkdirs();
        ZipInputStream zin = new ZipInputStream(new FileInputStream(apk));
        try {
            int count = 0;
            ZipEntry e;
            byte[] buf = new byte[65536];
            while ((e = zin.getNextEntry()) != null) {
                // aapt2 在 Windows 上会把 assets 子目录写成 "assets/scene_patch\file"，
                // 这里统一成正斜杠再匹配，免得 PC 打包的 APK 在设备上抽不出文件。
                String name = e.getName().replace('\\', '/');
                if (!name.startsWith(ASSET_DIR) || e.isDirectory()) {
                    continue;
                }
                String base = name.substring(ASSET_DIR.length());
                if (base.contains("/")) {
                    continue;
                }
                File fo = new File(outDir, base);
                OutputStream os = new FileOutputStream(fo);
                try {
                    int n;
                    while ((n = zin.read(buf)) > 0) {
                        os.write(buf, 0, n);
                    }
                } finally {
                    os.close();
                }
                count++;
            }
            log("extracted " + count + " patch files from " + apk);
            return count == ASSETS.length ? outDir : null;
        } finally {
            zin.close();
        }
    }

    /** 模块 APK 路径：优先 PackageManager.sourceDir（系统公开 API，最可靠），
     *  失败再退回 DexPathList 反射（LSPosed 内存加载模块 dex 时会失败） */
    private static String findModuleApk() {
        if (sApkPath != null) {
            return sApkPath;
        }
        Context ctx = ensureContext();
        if (ctx != null) {
            try {
                Object info = ctx.getPackageManager()
                        .getApplicationInfo("com.hu.sceneunlock", 0);
                String src = (String) info.getClass().getField("sourceDir").get(info);
                if (src != null && src.endsWith(".apk")) {
                    sApkPath = src;
                    log("module apk via PM: " + src);
                    return src;
                }
            } catch (Throwable t) {
                log("PM lookup failed: " + t);
            }
        }
        try {
            Object pathList = XposedHelpers.getObjectField(
                    MainHook.class.getClassLoader(), "pathList");
            Object[] elements = (Object[]) XposedHelpers.getObjectField(pathList, "dexElements");
            for (Object e : elements) {
                try {
                    Object dex = XposedHelpers.getObjectField(e, "dexFile");
                    if (dex != null) {
                        String f = XposedHelpers.getStringField(dex, "mFileName");
                        if (f != null && f.endsWith(".apk")) {
                            sApkPath = f;
                            return f;
                        }
                    }
                } catch (Throwable ignored) {
                }
                try {
                    Object p = XposedHelpers.getObjectField(e, "path");
                    if (p instanceof String && ((String) p).endsWith(".apk")) {
                        sApkPath = (String) p;
                        return sApkPath;
                    }
                    if (p instanceof File && p.toString().endsWith(".apk")) {
                        sApkPath = p.toString();
                        return sApkPath;
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable t) {
            log("findModuleApk: " + t);
        }
        return null;
    }

    private static boolean isDaemonRunning() {
        String out = execSu("pgrep -o scene-daemon", 5);
        return out != null && out.trim().matches("\\d+");
    }

    private static volatile int sMissRounds = 0;
    private static volatile long sLastHeartbeat = 0L;

    /** 自己把 scene-daemon 拉起来（等价于 App 的 O() 路径） */
    private static void startDaemon() {
        log("daemon missing -> starting via up.sh");
        String out = execSu("export port=14754; sh /storage/emulated/0/Android/data/"
                + "com.omarea.vtools/up.sh 2>&1 | tail -3", 30);
        log("start daemon: " + (out == null ? "(no output)" : out.trim().replace('\n', ' ')));
        sPatchedPid = null;
        sLastAttempt = 0L;              // 清冷却，立刻补
        requestPatch("watchdog: daemon restarted");
    }

    /** 通过宿主已授权的 su 通道执行命令（KernelSU/Magisk 通用） */
    private static synchronized String execSu(String cmd, int timeoutSec) {
        Process p = null;
        InputStream in = null;
        try {
            p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            try { p.getOutputStream().close(); } catch (Throwable ignored) { }
            StringBuilder sb = new StringBuilder();
            in = p.getInputStream();
            byte[] buf = new byte[4096];
            long deadline = System.currentTimeMillis() + timeoutSec * 1000L;
            while (System.currentTimeMillis() < deadline) {
                while (in.available() > 0) {
                    int n = in.read(buf);
                    if (n < 0) {
                        break;
                    }
                    sb.append(new String(buf, 0, n));
                }
                try {
                    int rc = p.exitValue();
                    // 收尾再读一次
                    while (in.available() > 0) {
                        int n = in.read(buf);
                        if (n < 0) {
                            break;
                        }
                        sb.append(new String(buf, 0, n));
                    }
                    log("su rc=" + rc);
                    return sb.toString();
                } catch (IllegalThreadStateException notYet) {
                    Thread.sleep(200L);
                }
            }
            p.destroy();
            log("su timeout after " + timeoutSec + "s");
            return sb.length() > 0 ? sb.toString() : null;
        } catch (Throwable t) {
            log("execSu failed: " + t);
            return null;
        } finally {
            // 每次 su 会开 3 个管道；不关就泄漏 fd，累积后所有 su 都失败（su rc=1）
            try { if (in != null) in.close(); } catch (Throwable ignored) { }
            try { if (p != null) p.getErrorStream().close(); } catch (Throwable ignored) { }
            try { if (p != null) p.destroy(); } catch (Throwable ignored) { }
        }
    }

    private static void log(String s) {
        XposedBridge.log(TAG + ": [patcher] " + s);
    }
}

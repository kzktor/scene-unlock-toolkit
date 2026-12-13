package com.hu.sceneunlock;

import android.content.Context;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * Scene工具箱 (com.omarea.vtools) 专业版解锁模块 —— 多版本 hook 表
 *
 *   N1 2026.12 Alpha1  : q40.g/u, dv.a,         e3.b/c     (daemon 4.1.0 / 2026.12.06)
 *   N1 2026.10 Alpha10 : s10.g/t, ns.a,         a3.b/c
 *   N1 2026.09 Alpha8  : zz.g/t,  vq.a,         b3.b/c
 *
 * 解锁链路（见 README「背景」）：
 *   L4 守护进程裁决漏斗 g(String)：把 daemon 对 "activate" 的应答原样透传
 *      （success@<ts> / expired / invalid / not-you / error，无签名无 MAC），
 *      本模块在这唯一漏斗处改写成 success@4102444800000（2100-01-01）。
 *   L2 授权缓存 a()（toString 的数据源）与状态机 b(String)/c() 同步强制为
 *      已激活 / 永久专业版。
 *   ROOT 功能门禁：工作模式 getter 在守护进程在线（r()）时强制返回 "root"，
 *      并把模式静态字段一起改掉，避免其它调用点读到 "basic"。
 *
 * 只改本机内存里的裁决结果：不写 SharedPreferences、不伪造服务端凭证、
 * 不改 APK 与数据，卸载即完全还原。
 */
public class MainHook implements IXposedHookLoadPackage {

    private static final String TAG = "SceneUnlock";
    private static final String TARGET_PKG = "com.omarea.vtools";

    /** 2100-01-01 00:00 UTC；Scene 状态机对 <1e12 的值会 ×1000 再格式化 */
    private static final long FAR_TS = 4102444800000L;
    private static final String FAR_DATE = "2099-12-31";
    private static final String SUCCESS_STATE = "success@" + FAR_TS;
    private static final String PERPETUAL_TYPE = "perpetual";
    private static final String TYPE_NAME_FALLBACK = "专业版(永久)";

    /* ---------------- 版本候选表（新版本在最前） ---------------- */

    /** 裁决漏斗 g(String) */
    private static final String[][] CAND_VERDICT = {
            {"a.q40", "g"},   // 2026.12 Alpha1
            {"a.s10", "g"},   // 2026.10 Alpha10
            {"a.zz", "g"},    // 2026.09 Alpha8
    };
    /** 工作模式 getter t()/u() -> String */
    private static final String[][] CAND_MODE = {
            {"a.q40", "u"},
            {"a.s10", "t"},
            {"a.zz", "t"},
    };
    /** 授权缓存取值 a() -> String（d3 继承 dv） */
    private static final String[][] CAND_CACHE = {
            {"a.dv", "a"},
            {"a.ns", "a"},
            {"a.vq", "a"},
    };
    /** 状态机 ActivatedStateModel b(String) */
    private static final String[][] CAND_STATE_B = {
            {"a.e3", "b"},
            {"a.a3", "b"},
            {"a.b3", "b"},
    };
    /** 状态机 c() 授权档位 */
    private static final String[][] CAND_STATE_C = {
            {"a.e3", "c"},
            {"a.a3", "c"},
            {"a.b3", "c"},
    };
    /** daemon 请求封装 M(String,String,Long)（诊断） */
    private static final String[][] CAND_REQ = {
            {"a.q40", "M"},
            {"a.s10", "M"},
            {"a.zz", "M"},
    };
    /** daemon 报文加密 j(String)（诊断） */
    private static final String[][] CAND_ENC = {
            {"a.q40", "j"},
            {"a.s10", "j"},
            {"a.zz", "j"},
    };
    /** 拉起 daemon：O(boolean) */
    private static final String[][] CAND_DAEMON_START = {
            {"a.q40", "O"},
            {"a.s10", "O"},
            {"a.zz", "O"},
    };
    /** ping：U(long) */
    private static final String[][] CAND_PING = {
            {"a.q40", "U"}, {"a.s10", "U"}, {"a.zz", "U"},
    };
    /** daemon 版本：o() */
    private static final String[][] CAND_VER = {
            {"a.q40", "o"}, {"a.s10", "o"}, {"a.zz", "o"},
    };
    /** socket 生命周期：h() 关闭连接 */
    private static final String[][] CAND_SOCK = {
            {"a.q40", "h"},
            {"a.s10", "h"},
            {"a.zz", "h"},
    };
    /** Toast / 对话框辅助类 */
    private static final String[] CAND_UI = {"a.lz1", "a.js1"};
    /** 兑换响应分发器：a(Context, X, String, ExchangeResponse) */
    private static final String[][] CAND_EXCHANGE = {
            {"a.o80", "a"},
            {"a.p50", "a"},
    };

    /** 工作模式静态字段候选名（各版本漂移） */
    private static final String[] MODE_FIELDS = {"n", "l", "m", "f"};

    private static int sInstalled = 0;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpp) throws Throwable {
        if (!TARGET_PKG.equals(lpp.packageName)) {
            return;
        }
        XposedBridge.log(TAG + ": entering " + lpp.packageName
                + " process=" + lpp.processName);
        installAll(lpp.classLoader);
        if (TARGET_PKG.equals(lpp.processName)) {
            hookAppAttach(lpp.classLoader);
        }
    }

    /** 拿宿主 Context（供 daemon 自动补丁释放 assets 用）。
     *  魔改 LSPosed 的 legacy XposedHelpers 缺 findAndHookMethod 变体，
     *  必须用 findClass + hookMethod 组合。 */
    private static void hookAppAttach(ClassLoader cl) {
        try {
            Class<?> appClz = XposedHelpers.findClass("android.app.Application", cl);
            int hit = 0;
            for (Method m : appClz.getDeclaredMethods()) {
                if (!"attach".equals(m.getName())) {
                    continue;
                }
                Class<?>[] ps = m.getParameterTypes();
                if (ps.length == 1 && Context.class.isAssignableFrom(ps[0])) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object ctx = param.args != null && param.args.length > 0
                                    ? param.args[0] : null;
                            if (ctx instanceof Context) {
                                DaemonPatcher.onAttach((Context) ctx);
                            }
                        }
                    });
                    hit++;
                }
            }
            XposedBridge.log(TAG + ": hooked Application.attach x" + hit + " (patcher armed)");
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": hook Application.attach FAILED: " + t
                    + " (verdict hook 仍会兜底触发)");
        }
    }

    private static synchronized void installAll(ClassLoader cl) {
        if (sInstalled == 0) {
            sInstalled = 1;
        }
        int before = sInstalled;

        // 记住命中的类，供 daemon 打完补丁后强制重新 activate（见 forceReauth）
        sFunnelCls = tryAnyHookRet(cl, CAND_VERDICT, new Class[]{String.class},
                new DaemonVerdictHook(true));
        tryAnyHook(cl, CAND_MODE, new Class[0], new WorkingModeHook());
        sCacheCls = tryAnyHookRet(cl, CAND_CACHE, new Class[0],
                new DaemonVerdictHook(false));
        tryAnyHook(cl, CAND_STATE_B, new Class[]{String.class}, new StateModelHook(false));
        tryAnyHook(cl, CAND_STATE_C, new Class[0], new StateModelHook(true));

        // ---- 诊断探针：定位守护进程数据通道（请求/加密，仅打日志）----
        tryAnyHookByName(cl, CAND_REQ, 3, new MainThreadGuardHook());
        tryAnyHookByName(cl, CAND_ENC, 1, new DiagHook("ENC"));
        // daemon 生命周期探针：谁在拉起 / 谁在关 socket / 谁在重连
        // 拦截 O(boolean)：App 的 KeepAliveService 会周期性 killall+重开 daemon，
        // 把会话授权打断（Unknown error + 数据停更）。只有"当前 daemon 已被补过"才拦，
        // 真没 daemon 时放行让它自己拉起来。
        tryAnyHookByName(cl, CAND_SOCK, 0, new DiagHook("SOCK"));
        tryAnyHookByName(cl, CAND_DAEMON_START, 1, new DaemonStartHook());
        // tryAnyHookByName(cl, CAND_PING, 1, new TimingProbe("ping(U)"));   // 诊断用，已关
        // tryAnyHookByName(cl, CAND_VER, 0, new TimingProbe("version(o)"));  // 诊断用，已关
        // startKeepStateConnected(cl);   // 实测无效，已停用
        // tryHookExecArgs(cl);   // 方案A：会破坏 App 的启动握手，已停用
        tryHookForceNonAdbStart(cl);
        // tryHookPingAlwaysOk(cl);       // 实测无效，已停用
        tryHookKillallExec(cl);
        tryHookKillallFilter(cl);

        // ---- 服务器侧重验弹窗抑制 ----
        // tryHookUiBroad(cl);   // 诊断用，已关：a.lz1 有 27 个方法，部分每帧调用
        // startOverlayRescue(cl);   // 会重复创建悬浮窗，已撤
        // forceMiniOverlayOff(cl);   // 用户要求不改：不做任何偏好写入
        tryHookNoBlankText(cl);
        // tryHookMonitorMini(cl);   // 强制四个偏好为 true 会让熄屏/亮屏后创建全部悬浮窗，已撤
        tryHookLz1Text(cl);
        tryHookToast(cl);     // 只记录文案，不拦截
        // tryHookChannelClose(cl);  // 诊断用，已关：每次 close 都构造 Throwable 栈
        ensurePatcherAttached();
        startUiWatchdog();
        tryHookServerDispatch(cl);
        tryHookPopupFilter(cl);

        XposedBridge.log(TAG + ": hooks installed, tags=" + (sInstalled - before + 1)
                + " verdict=" + lastTarget(CAND_VERDICT)
                + " mode=" + lastTarget(CAND_MODE)
                + " state=" + lastTarget(CAND_STATE_B));
    }

    private static String lastTarget(String[][] table) {
        for (String[] c : table) {
            if (INSTALLED.contains(c[0] + "." + c[1])) {
                return c[0] + "." + c[1];
            }
        }
        return "(none)";
    }

    /** 与 tryAnyHook 相同，但返回命中的类（找不到返回 null） */
    private static Class<?> tryAnyHookRet(ClassLoader cl, String[][] candidates,
                                          Class<?>[] sig, XC_MethodHook hook) {
        for (String[] c : candidates) {
            try {
                Class<?> k = XposedHelpers.findClass(c[0], cl);
                Method m = k.getDeclaredMethod(c[1], sig);
                if (!INSTALLED.contains(c[0] + "." + c[1])) {
                    XposedBridge.hookMethod(m, hook);
                    INSTALLED.add(c[0] + "." + c[1]);
                    XposedBridge.log(TAG + ": hooked " + c[0] + "." + c[1]);
                }
                return k;
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": hook " + c[0] + "." + c[1] + " FAILED: " + t);
            }
        }
        return null;
    }

    /**
     * 用 App 自己的激活码重发一次 activate。
     *
     * daemon 重启（或被 kill 后由 App 重新拉起）之后，App 只会重连 socket，不会重新激活，
     * 而 daemon 的授权是会话级的 → exec 类 action 全返回空、界面显示 Unknown error 且不再
     * 刷新。这里：关掉旧连接 → 用 prefs 里的 random_id2 重发 activate → daemon（已打补丁）
     * 返回 success → 会话被授权 → 数据恢复。
     */
    public static void reactivate() {
        try {
            if (sFunnelCls == null) {
                return;
            }
            String code = "";
            try {
                Class<?> ui = sCacheCls != null ? sCacheCls.getClassLoader().loadClass("a.lz1")
                        : sFunnelCls.getClassLoader().loadClass("a.lz1");
                Method prefsM = ui.getDeclaredMethod("C");
                Object prefs = prefsM.invoke(null);
                Method get = prefs.getClass().getMethod("getString", String.class, String.class);
                Object v = get.invoke(prefs, "random_id2", "");
                if (v instanceof String) {
                    code = (String) v;
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": reactivate prefs read failed: " + t);
            }
            // 注意：这里绝对不能调 h() 关连接。
            // h() 会让正在读的 ir1 线程抛 AsynchronousCloseException，
            // App 收到 onDisconnect → tryReconnect → 数据断一拍（正是"卡一下"）。
            // g() 自己会复用现有连接，不需要先关。
            Method g = sFunnelCls.getDeclaredMethod("g", String.class);
            Object r = g.invoke(null, code);
            XposedBridge.log(TAG + ": reactivate code="
                    + (code.length() > 6 ? code.substring(0, 6) + "…" : "[" + code + "]")
                    + " -> " + r);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": reactivate failed: " + t);
        }
    }

    private static volatile long sLastNudge = 0L;
    private static final ThreadLocal<Boolean> IN_REACT = new ThreadLocal<Boolean>();

    /**
     * 数据通道返回空（daemon 回了空串）时调用：限流 10s，重新 activate 一次。
     * daemon 的授权是会话级的，会话掉了但进程还在时没有 pid 变化，看门狗不会重补，
     * 只能靠这里把会话续上。
     */
    public static void nudge() {
        if (Boolean.TRUE.equals(IN_REACT.get())) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - sLastNudge < 60_000L) {
            return;
        }
        sLastNudge = now;
        try {
            IN_REACT.set(Boolean.TRUE);
            XposedBridge.log(TAG + ": data empty -> re-activate");
            clearLicenseCache();
            reactivate();
        } finally {
            IN_REACT.remove();
        }
    }

    /** 清掉 App 侧的授权缓存（下一次读取会重新走 daemon） */
    public static void clearLicenseCache() {
        try {
            if (sCacheCls != null) {
                for (Field f : sCacheCls.getDeclaredFields()) {
                    if (java.lang.reflect.Modifier.isStatic(f.getModifiers())
                            && java.util.Map.class.isAssignableFrom(f.getType())) {
                        f.setAccessible(true);
                        Object m = f.get(null);
                        if (m instanceof java.util.Map) {
                            ((java.util.Map<?, ?>) m).clear();
                            XposedBridge.log(TAG + ": license cache cleared (" + f.getName() + ")");
                        }
                    }
                }
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": clearLicenseCache failed: " + t);
        }
    }

    private static volatile Class<?> sFunnelCls;
    private static volatile Class<?> sCacheCls;

    private static final java.util.HashSet<String> INSTALLED = new java.util.HashSet<>();

    // ------------------------------------------------------------------
    // 服务器响应弹窗抑制。
    // Scene 的发卡服务器（/release-activate2、/release-exchange）在设备与激活码
    // 绑定不符时返回失败，App 据此弹出盗版提示并中断流程；这条链路不经过 daemon
    // 裁决漏斗，需在响应分发处单独处理。真实兑换成功路径原样放行。
    // ------------------------------------------------------------------
    private static final String EXCHANGE_RESP = "com.omarea.model.ExchangeResponse";
    private static volatile Method sGetExchanged, sGetActivated, sGetFound, sGetNumber, sGetUsed;

    private static void tryHookServerDispatch(ClassLoader cl) {
        for (String[] c : CAND_EXCHANGE) {
            try {
                Class<?> dispatch = XposedHelpers.findClass(c[0], cl);
                Class<?> respClz = XposedHelpers.findClass(EXCHANGE_RESP, cl);
                for (Method m : dispatch.getDeclaredMethods()) {
                    Class<?>[] ps = m.getParameterTypes();
                    if (!c[1].equals(m.getName()) || ps.length != 4
                            || !ps[0].getName().equals(c[0])
                            || ps[2] != String.class || ps[3] != respClz) {
                        continue;
                    }
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            Object resp = param.args.length > 3 ? param.args[3] : null;
                            if (serverRejected(resp)) {
                                param.setResult(null);
                                XposedBridge.log(TAG + ": server-rejected exchange response suppressed");
                            }
                        }

                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            if (param.hasThrowable()) {
                                XposedBridge.log(TAG + ": exchange dispatch exception swallowed: "
                                        + param.getThrowable());
                                param.setThrowable(null);
                            }
                        }
                    });
                    INSTALLED.add(c[0] + "." + c[1] + "/4");
                    XposedBridge.log(TAG + ": hooked " + c[0] + "." + c[1] + "/4 (exchange dispatch)");
                    return;
                }
                XposedBridge.log(TAG + ": hook " + c[0] + "." + c[1] + "/4 NOT FOUND");
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": hook " + c[0] + "." + c[1] + "/4 FAILED: " + t);
            }
        }
    }

    /** 判断兑换响应是否为"服务器拒绝"（模块用户无需关注这些失败弹窗） */
    private static boolean serverRejected(Object resp) {
        if (resp == null) {
            return true;
        }
        try {
            if (sGetExchanged == null) {
                synchronized (MainHook.class) {
                    if (sGetExchanged == null) {
                        Class<?> c = resp.getClass();
                        sGetExchanged = c.getMethod("getExchanged");
                        sGetActivated = c.getMethod("getActivated");
                        sGetFound = c.getMethod("getFound");
                        sGetNumber = c.getMethod("getNumber");
                        sGetUsed = c.getMethod("getUsed");
                    }
                }
            }
            boolean exchanged = (Boolean) sGetExchanged.invoke(resp);
            boolean activated = (Boolean) sGetActivated.invoke(resp);
            if (exchanged || activated) {
                return false; // 真实兑换/绑定成功路径，放行原逻辑
            }
            boolean found = (Boolean) sGetFound.invoke(resp);
            if (!found) {
                return true; // 服务器未找到记录 / 设备不符 → 盗版提示来源
            }
            int number = (Integer) sGetNumber.invoke(resp);
            int used = (Integer) sGetUsed.invoke(resp);
            return number <= used; // 次数耗尽 → 抑制；有效未用 → 放行确认对话框
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": serverRejected reflective fail: " + t);
            return false; // 判定失败时放行，不误伤
        }
    }

    // ------------------------------------------------------------------
    // 弹窗文案过滤兜底层：所有 license 失败类 toast/对话框都经过 UI 辅助类
    // （Alpha1: a.lz1 / Alpha10: a.js1），按中英文案精确特征拦截
    // ------------------------------------------------------------------
    private static final String[] POPUP_BLOCKLIST = {
            "Unknown error", "未知错误", "奇怪的错误",
            "兑换失败", "兑换次数耗尽", "兑换码使用次数已用完", "Run out of exchanges",
            "你可能输入了无效的兑换码", "invalid exchange code",
            "但激活设备时出现错误", "an error occurred when activating the device",
            "激活失败", "Unable to activate", "Activation failed",
            "激活信息无效", "启动失败", "Startup failed",
            "试用时间已结束", "trial period has ended",
            "授权已于", "License expired in", "激活已失效", "License Expired",
            "可用积分为0", "available credits for this account is 0",
            "请重新购买", "re-purchase",
            "同步超时", "Synchronize timeout",
            "同步激活状态失败", "Failed to synchronize the activation state",
            "请检查网络是否顺畅，以及Scene是否更新到最近版本",
            "Please check whether the network is available",
    };

    private static boolean popupBlocked(CharSequence text) {
        if (text == null) {
            return false;
        }
        // 不区分大小写：实际弹的是小写 "unknown error"，之前只匹配大写所以漏了
        String s = text.toString().toLowerCase(java.util.Locale.ROOT);
        for (String marker : POPUP_BLOCKLIST) {
            if (s.contains(marker.toLowerCase(java.util.Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static void tryHookPopupFilter(ClassLoader cl) {
        for (String uiCls : CAND_UI) {
            try {
                Class<?> ui = XposedHelpers.findClass(uiCls, cl);
                int hits = 0;
                for (Method m : ui.getDeclaredMethods()) {
                    Class<?>[] ps = m.getParameterTypes();
                    boolean isToast = m.getName().equals("X") && ps.length == 2
                            && ps[0] == String.class && ps[1] == int.class;
                    boolean isDialog = (m.getName().equals("a") || m.getName().equals("F"))
                            && ps.length == 4 && ps[1] == String.class
                            && (ps[2] == String.class || ps[2] == CharSequence.class)
                            && ps[3] == Runnable.class;
                    boolean isDialogZ = m.getName().equals("Z") && ps.length == 6
                            && ps[1] == String.class && ps[2] == String.class
                            && ps[3] == Runnable.class;
                    if (!isToast && !isDialog && !isDialogZ) {
                        continue;
                    }
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            for (Object a : param.args) {
                                if (a instanceof CharSequence && popupBlocked((CharSequence) a)) {
                                    XposedBridge.log(TAG + ": popup suppressed: "
                                            + trunc(a, 60));
                                    param.setResult(null);
                                    return;
                                }
                            }
                        }
                    });
                    hits++;
                }
                if (hits > 0) {
                    INSTALLED.add(uiCls + ".popupfilter");
                    XposedBridge.log(TAG + ": popup filter hooked x" + hits + " (" + uiCls + ")");
                    return;
                }
                XposedBridge.log(TAG + ": popup filter " + uiCls + " no match");
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": popup filter " + uiCls + " FAILED: " + t);
            }
        }
    }

    /** 类名多候选版 tryHook：按顺序尝试每个 (class, method)，首个成功即止 */
    private static void tryAnyHook(ClassLoader cl, String[][] candidates,
                                   Class<?>[] sig, XC_MethodHook hook) {
        for (String[] c : candidates) {
            if (tryHook(cl, c[0], c[1], sig, hook)) {
                return;
            }
        }
        StringBuilder sb = new StringBuilder("hook [");
        for (int i = 0; i < candidates.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append(candidates[i][0]).append('.').append(candidates[i][1]);
        }
        XposedBridge.log(TAG + ": " + sb.append("] FAILED: no candidate matched").toString());
    }

    private static void tryAnyHookByName(ClassLoader cl, String[][] candidates,
                                         int paramCount, XC_MethodHook hook) {
        for (String[] c : candidates) {
            if (tryHookByName(cl, c[0], c[1], paramCount, hook)) {
                return;
            }
        }
    }

    private static boolean tryHookByName(ClassLoader cl, String className, String methodName,
                                         int paramCount, XC_MethodHook hook) {
        String key = className + "." + methodName + "/" + paramCount;
        if (INSTALLED.contains(key)) {
            return true;
        }
        try {
            Class<?> c = XposedHelpers.findClass(className, cl);
            int hit = 0;
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals(methodName) && m.getParameterTypes().length == paramCount) {
                    XposedBridge.hookMethod(m, hook);
                    hit++;
                }
            }
            if (hit > 0) {
                INSTALLED.add(key);
                XposedBridge.log(TAG + ": hooked " + key + " x" + hit);
                return true;
            }
            XposedBridge.log(TAG + ": hook " + key + " NOT FOUND");
            return false;
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": hook " + key + " FAILED: " + t);
            return false;
        }
    }

    private static String trunc(Object o, int max) {
        if (o == null) return "null";
        String s = (o instanceof byte[]) ? ("bytes[" + ((byte[]) o).length + "]")
                : String.valueOf(o);
        s = s.replace('\n', ' ');
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    /**
     * O(boolean)：App 的"拉起 daemon"动作。它内部会先 `killall scene-daemon` 再重开，
     * 而 daemon 的授权是会话级的——一重启会话就失效，界面停在 Unknown error、数据不刷新。
     * 只要当前 daemon 活着且已打补丁，就直接返回 true 跳过整套动作。
     */
    /**
     * App 杀 daemon 的方式是「起一个 su shell，再往它的 stdin 写 killall scene-daemon」，
     * 不走 Runtime.exec 参数，所以只能在流上截。
     * 这里 hook java.lang.UNIXProcess#getOutputStream，把写进子进程 stdin 的字节过一遍：
     * 出现 killall scene-daemon 就替换成 echo（保留行数，避免把后续脚本的时序打乱）。
     */
    private static void tryHookKillallFilter(ClassLoader cl) {
        try {
            Class<?> pc = XposedHelpers.findClass("java.lang.UNIXProcess", cl);
            int hit = 0;
            for (Method m : pc.getDeclaredMethods()) {
                if (!"getOutputStream".equals(m.getName()) || m.getParameterTypes().length != 0) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        Object r = param.getResult();
                        if (r instanceof java.io.OutputStream) {
                            param.setResult(new KillallFilterStream((java.io.OutputStream) r));
                        }
                    }
                });
                hit++;
            }
            XposedBridge.log(TAG + ": killall filter hooked x" + hit);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": killall filter FAILED: " + t);
        }
    }

    /**
     * q40.U(long) 是"daemon 是否在线"的 ping。
     * O() 里 U(32L) 成功且 A==3 时直接 return，永远走不到 killall + up.sh 那条重启路径；
     * 我们这套的 daemon 会话是伪造的，ping 偶尔返回 false → 掉进 root 分支 → 杀 daemon 重启
     * （实测每 ~126 秒一次、数据断 1.7~2.2 秒）。
     * 这里：只要进程真的活着，就强制返回 true。
     */
    private static void tryHookPingAlwaysOk(ClassLoader cl) {
        try {
            Class<?> q = XposedHelpers.findClass("a.q40", cl);
            int n = 0;
            for (Method m : q.getDeclaredMethods()) {
                if (!"U".equals(m.getName()) || m.getReturnType() != boolean.class
                        || m.getParameterTypes().length != 1
                        || m.getParameterTypes()[0] != long.class) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        if (Boolean.TRUE.equals(param.getResult())) {
                            return;
                        }
                        if (pidsAlive()) {
                            param.setResult(Boolean.TRUE);
                            XposedBridge.log(TAG + ": U() forced true (daemon alive)");
                        }
                    }
                });
                n++;
            }
            XposedBridge.log(TAG + ": q40.U ping hook x" + n);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": q40.U hook failed: " + t);
        }
    }

    /**
     * 在命令参数层把 up.sh 换成我们的副本（保留 PID 握手、去掉 killall -9）。
     * 覆盖 Runtime.exec 各重载与 ProcessBuilder.start。
     */
    private static void tryHookExecArgs(ClassLoader cl) {
        try {
            Class<?> rt = XposedHelpers.findClass("java.lang.Runtime", cl);
            for (final Method m : rt.getDeclaredMethods()) {
                if (!"exec".equals(m.getName())) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        rewriteArgs(param.args);
                    }
                });
            }
            Class<?> pb = XposedHelpers.findClass("java.lang.ProcessBuilder", cl);
            for (final Method m : pb.getDeclaredMethods()) {
                if (!"start".equals(m.getName()) || m.getParameterTypes().length != 0) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        try {
                            Object self = param.thisObject;
                            Object cmdObj = XposedHelpers.callMethod(self, "command");
                            if (cmdObj instanceof java.util.List) {
                                @SuppressWarnings("unchecked")
                                java.util.List<Object> list = (java.util.List<Object>) cmdObj;
                                for (int i = 0; i < list.size(); i++) {
                                    Object v = list.get(i);
                                    if (v instanceof String && ((String) v).contains("/files/up.sh")) {
                                        list.set(i, NO_KILL_UP);
                                        XposedBridge.log(TAG + ": exec arg up.sh -> nokill");
                                    }
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                });
            }
            XposedBridge.log(TAG + ": exec-args hook installed");
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": exec-args hook failed: " + t);
        }
    }

    private static void rewriteArgs(Object[] args) {
        try {
            for (int i = 0; i < args.length; i++) {
                Object v = args[i];
                if (v instanceof String && ((String) v).contains("/files/up.sh")) {
                    args[i] = ((String) v).replace("/data/data/com.omarea.vtools/files/up.sh", NO_KILL_UP)
                            .replace("/data/user/0/com.omarea.vtools/files/up.sh", NO_KILL_UP);
                    XposedBridge.log(TAG + ": exec arg rewritten");
                } else if (v instanceof String[]) {
                    String[] arr = (String[]) v;
                    for (int j = 0; j < arr.length; j++) {
                        if (arr[j] != null && arr[j].contains("/files/up.sh")) {
                            arr[j] = arr[j].replace("/data/data/com.omarea.vtools/files/up.sh", NO_KILL_UP)
                                    .replace("/data/user/0/com.omarea.vtools/files/up.sh", NO_KILL_UP);
                            XposedBridge.log(TAG + ": exec argv rewritten");
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * q40.O(boolean) 的 true 分支才是"写 killall scene-daemon + sh up.sh"那条路
     * （R() 里 O(str2.equals("adb"))，su 形态被判成 adb 时触发）。
     * 我们的 q40.u() hook 强制 root，但 S() 偶尔仍返回 "adb" → 每 ~2 分钟杀一次 daemon。
     * 这里把参数强制成 false：走 U(32) + 状态判断的非 adb 分支，不碰 killall。
     */
    private static void tryHookForceNonAdbStart(ClassLoader cl) {
        try {
            Class<?> q = XposedHelpers.findClass("a.q40", cl);
            int n = 0;
            for (Method m : q.getDeclaredMethods()) {
                if (!"O".equals(m.getName()) || m.getParameterTypes().length != 1
                        || m.getParameterTypes()[0] != boolean.class) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        // 取证：记录每次进入 O() 的调用栈，定位是谁在周期性触发重启
                        StackTraceElement[] st = new Throwable().getStackTrace();
                        StringBuilder sb = new StringBuilder("O() called by:");
                        for (int i = 1; i < st.length && i < 12; i++) {
                            sb.append("\n    ").append(st[i]);
                        }
                        XposedBridge.log(TAG + ": " + sb);
                        // daemon 活着就直接判成功：整个函数体（killall + sh up.sh）都不执行
                        if (pidsAlive()) {
                            param.setResult(Boolean.TRUE);
                            XposedBridge.log(TAG + ": O() short-circuited (daemon alive)");
                            return;
                        }
                        if (Boolean.TRUE.equals(param.args[0])) {
                            param.args[0] = Boolean.FALSE;
                        }
                    }
                });
                n++;
            }
            XposedBridge.log(TAG + ": q40.O non-adb hook x" + n);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": q40.O hook failed: " + t);
        }
    }

    /**
     * 把 q40.A（1=空闲 2=启动中 3=已连接 4=?）维持在 3。
     * O() / R() 里只有 A==1 才会去 killall + up.sh；保持 3 就等于"daemon 一直是好的"，
     * App 不会再去重启它（正版正是这个状态，所以不会出现每 2 分钟的换代）。
     */
    private static void startKeepStateConnected(final ClassLoader cl) {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                java.lang.reflect.Field fa = null;
                Class<?> q = null;
                try {
                    q = XposedHelpers.findClass("a.q40", cl);
                    fa = q.getDeclaredField("A");
                    fa.setAccessible(true);
                } catch (Throwable t2) {
                    XposedBridge.log(TAG + ": state keep failed: " + t2);
                    return;
                }
                for (;;) {
                    try {
                        Thread.sleep(3_000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        int cur = fa.getInt(null);
                        if (cur != 3 && pidsAlive()) {
                            fa.setInt(null, 3);
                            XposedBridge.log(TAG + ": state A " + cur + " -> 3 (daemon alive)");
                        }
                    } catch (Throwable ignored) {
                    }
                }
            }
        }, "SceneUnlock-StateKeep");
        t.setDaemon(true);
        t.start();
        XposedBridge.log(TAG + ": state keeper started");
    }

    /** 进程是否真的存在（不需要 root：/proc 里能读到自己的 app 进程集合即可） */
    static boolean pidsAlive() {
        try {
            java.io.File f = new java.io.File("/proc");
            String[] ps = f.list();
            if (ps == null) {
                return false;
            }
            for (String p : ps) {
                if (p.isEmpty() || p.charAt(0) < '0' || p.charAt(0) > '9') {
                    continue;
                }
                try {
                    byte[] raw = new byte[128];
                    java.io.FileInputStream in = new java.io.FileInputStream("/proc/" + p + "/cmdline");
                    int len = in.read(raw);
                    in.close();
                    if (len > 0) {
                        String cmd = new String(raw, 0, len, "UTF-8");
                        if (cmd.contains("scene-daemon")) {
                            return true;
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    /** e3 状态机在 root 模式分支里执行 q40.m("killall scene-daemon")，把 daemon 杀掉重启 */
    private static void tryHookKillallExec(ClassLoader cl) {
        try {
            Class<?> q = XposedHelpers.findClass("a.q40", cl);
            int n = 0;
            for (Method m : q.getDeclaredMethods()) {
                if (!"m".equals(m.getName()) || m.getParameterTypes().length != 1
                        || m.getParameterTypes()[0] != String.class) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        Object a = param.args[0];
                        if (a instanceof String && isDaemonKill((String) a)) {
                            param.setResult(null);
                            XposedBridge.log(TAG + ": blocked q40.m killall scene-daemon");
                        }
                    }
                });
                n++;
            }
            XposedBridge.log(TAG + ": q40.m killall hook x" + n);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": q40.m hook failed: " + t);
        }
    }

    private static final class KillallFilterStream extends java.io.OutputStream {
        private final java.io.OutputStream out;

        KillallFilterStream(java.io.OutputStream o) {
            this.out = o;
        }

        @Override
        public void write(int b) throws java.io.IOException {
            out.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws java.io.IOException {
            if (len > 0 && len <= 4096) {
                String s = new String(b, off, len, java.nio.charset.StandardCharsets.UTF_8);
                if (s.contains("up.sh") && !s.contains("UP.SH LOGGED")) {
                    StackTraceElement[] st = new Throwable().getStackTrace();
                    StringBuilder sb = new StringBuilder("UP.SH CALLER:");
                    for (int i = 1; i < st.length && i < 14; i++) {
                        sb.append("\n    ").append(st[i]);
                    }
                    XposedBridge.log(TAG + ": " + sb);
                }
                boolean changed = false;

                if (s.contains("killall scene-daemon")) {
                    s = s.replace("killall scene-daemon", "echo skip-daemon-kill");
                    changed = true;
                }
                // up.sh 每次都被 App 重写回带 killall -9 的版本（第 18/20/70 行），
                // 所以在它被执行前把路径换成我们那份去掉 killall 的副本

                if (changed) {
                    byte[] nb = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    String t = s.trim().replace('\n', ' ');

                    XposedBridge.log(TAG + ": stream -> " + t.substring(0, Math.min(t.length(), 130)));
                    out.write(nb, 0, nb.length);
                    return;
                }
            }
            out.write(b, off, len);
        }

        @Override
        public void flush() throws java.io.IOException {
            out.flush();
        }

        @Override
        public void close() throws java.io.IOException {
            out.close();
        }
    }

    /**
     * q40.h() = 关 socket。App 在请求之间频繁调用它，每次都重连，
     * 就是"偶发报错/看着卡一下"的来源。刚成功过的 3 秒内不关。
     */
    private static final class SocketKeepHook extends XC_MethodHook {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
            try {
                // zc.e()（界面 10s 刷新）末尾会调 h() 关连接，
                // 读线程随即 AsynchronousCloseException → onDisconnect → 重连，
                // 界面数据每 10 秒断一拍。连接还活着且刚成功过就别关。
                if (!sInCloseSocket) {
                    try {
                        // 用 q40.q() 取值（返回已连接的 channel 或 null），比直接读字段可靠
                        Object ch = sFunnelCls.getDeclaredMethod("q").invoke(null);
                        boolean alive = ch instanceof java.nio.channels.SocketChannel
                                && ((java.nio.channels.SocketChannel) ch).isConnected();
                        long ok = sLastOk;
                        if (alive && (ok == 0L || System.currentTimeMillis() - ok < 5000L)) {
                            param.setResult(null);
                            XposedBridge.log(TAG + ": h() skipped (connection healthy)");
                            return;
                        }
                    } catch (Throwable ignored) {
                    }
                }
            } catch (Throwable ignored) {
            }
            XposedBridge.log(TAG + ": socket closed (idle/exception path)");
        }
    }

    /**
     * 广谱兜底：把 a.lz1（Toast/对话框辅助）里**所有** static 方法都挂上，
     * 只要参数里出现 CharSequence：
     *   - 一律把文案写进日志（便于定位到底是哪句提示）
     *   - 命中黑名单就整条吞掉（setResult(null)）
     */
    private static void tryHookUiBroad(ClassLoader cl) {
        for (String cls : CAND_UI) {
            try {
                Class<?> ui = XposedHelpers.findClass(cls, cl);
                int n = 0;
                for (final Method m : ui.getDeclaredMethods()) {
                    if (!java.lang.reflect.Modifier.isStatic(m.getModifiers())) {
                        continue;
                    }
                    final Class<?>[] ps = m.getParameterTypes();
                    boolean hasText = false;
                    for (Class<?> c : ps) {
                        if (c == String.class || c == CharSequence.class) {
                            hasText = true;
                            break;
                        }
                    }
                    if (!hasText) {
                        continue;
                    }
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            for (Object a : param.args) {
                                if (!(a instanceof CharSequence)) {
                                    continue;
                                }
                                String txt = a.toString();
                                if (txt.length() < 2) {
                                    continue;
                                }
                                if (popupBlocked(txt)) {
                                    param.setResult(null);
                                    XposedBridge.log(TAG + ": ui suppressed (" + m.getName()
                                            + ") text=" + txt.replace('\n', ' '));
                                    return;
                                }
                                // 非拦截项不写日志：logcat 写入本身有开销，
                                // 界面每帧刷一次会把主线程拖慢
                                
                            }
                        }
                    });
                    n++;
                }
                XposedBridge.log(TAG + ": ui broad hooks " + cls + " x" + n);
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": ui broad hook FAILED " + cls + ": " + t);
            }
        }
    }

    private static final java.util.Map<Integer, String> LAST_TEXT =
            new java.util.concurrent.ConcurrentHashMap<Integer, String>();

    private static final java.util.Map<Integer, String> TOAST_TEXT =
            java.util.Collections.synchronizedMap(
                    new java.util.WeakHashMap<Integer, String>());

    /**
     * 直接盯 Toast：记录文案并在命中黑名单时拦掉。
     * 这样无论哪条代码路径弹的提示都能被看到（日志里带原文），也能吞掉。
     */
    private static void tryHookToast(ClassLoader cl) {
        try {
            Class<?> toast = XposedHelpers.findClass("android.widget.Toast", cl);
            for (Method m : toast.getDeclaredMethods()) {
                if ("setText".equals(m.getName()) && m.getParameterTypes().length == 1
                        && m.getParameterTypes()[0] == CharSequence.class) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object t = param.args != null && param.args.length > 0
                                    ? param.args[0] : null;
                            if (t instanceof CharSequence) {
                                TOAST_TEXT.put(System.identityHashCode(param.thisObject),
                                        t.toString());
                            }
                        }
                    });
                } else if ("show".equals(m.getName()) && m.getParameterTypes().length == 0) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            String txt = TOAST_TEXT.get(System.identityHashCode(param.thisObject));
                            if (txt == null) {
                                return;
                            }
                            XposedBridge.log(TAG + ": toast: " + txt.replace('\n', ' '));
                            if (popupBlocked(txt)) {
                                param.setResult(null);
                                XposedBridge.log(TAG + ": toast suppressed");
                            }
                        }
                    });
                }
            }
            XposedBridge.log(TAG + ": toast hooks installed");
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": toast hook FAILED: " + t);
        }
    }

    /** 是否是"杀掉 scene-daemon"的命令（兼容 killall -9 / pkill -f 等写法） */
    static boolean isDaemonKill(String cmd) {
        if (cmd == null) {
            return false;
        }
        String c = cmd.toLowerCase();
        boolean killer = c.contains("killall") || c.contains("pkill") || c.contains("kill -");
        return killer && c.contains("scene-daemon");
    }

    private static final String NO_KILL_UP = "/data/local/tmp/scene_patch/up_nokill.sh";
    private static volatile boolean sInCloseSocket = false;

    /** 强制关闭 daemon socket（重新连接用）；跳过 SocketKeepHook 的"保留"逻辑 */
    static void closeSocket() {
        if (sFunnelCls == null || sInCloseSocket) {
            return;
        }
        try {
            sInCloseSocket = true;
            sFunnelCls.getDeclaredMethod("h").invoke(null);
        } catch (Throwable ignored) {
        } finally {
            sInCloseSocket = false;
        }
    }

    /**
     * 悬浮窗自救：ij0(FPS)/cj0/bj0 各有静态 "已显示" 开关，
     * b() 里 if(flag) return，所以视图被 removeViewImmediate 摘掉后永远回不来
     * （nj0 因为有 Timer 会自救，所以只剩 CPU/GPU 那个还在）。
     * 这里每 5 秒检查：静态 View 字段没有 parent（已被摘）→ 清开关 → 重新显示。
     */
    private static void startOverlayRescue(final ClassLoader cl) {
        final android.os.Handler ui = new android.os.Handler(android.os.Looper.getMainLooper());
        ui.postDelayed(new Runnable() {
            @Override
            public void run() {
                String[][] comps = {
                        {"a.ij0", "c", "p", "o"},
                        {"a.cj0", "b", "E", "D"},
                        {"a.bj0", "b", "f", "e"},
                };
                {
                    for (String[] c : comps) {
                        try {
                            Class<?> k = XposedHelpers.findClass(c[0], cl);
                            java.lang.reflect.Field vf = null;
                            java.lang.reflect.Field bf = null;
                            for (java.lang.reflect.Field f : k.getDeclaredFields()) {
                                if (!java.lang.reflect.Modifier.isStatic(f.getModifiers())) {
                                    continue;
                                }
                                if (android.view.View.class.isAssignableFrom(f.getType())) {
                                    vf = f;
                                } else if (f.getType() == Boolean.class
                                        && !java.lang.reflect.Modifier.isFinal(f.getModifiers())) {
                                    bf = f;
                                }
                            }
                            if (vf == null || bf == null) {
                                continue;
                            }
                            vf.setAccessible(true);
                            bf.setAccessible(true);
                            Object v = vf.get(null);
                            boolean attached = v instanceof android.view.View
                                    && ((android.view.View) v).getParent() != null;
                            if (attached) {
                                continue;
                            }
                            Object flag = bf.get(null);
                            if (Boolean.TRUE.equals(flag)) {
                                bf.set(null, Boolean.FALSE);   // 清掉"已显示"标志
                                XposedBridge.log(TAG + ": overlay rescue " + c[0]
                                        + " (flag reset)");
                            }
                            Method show = null;
                            for (Method m2 : k.getDeclaredMethods()) {
                                if (m2.getName().equals(c[1]) && m2.getParameterTypes().length == 0) {
                                    show = m2;
                                    break;
                                }
                            }
                            if (show != null) {
                                show.setAccessible(true);
                                Object inst;
                                try {
                                    inst = k.getDeclaredConstructor(android.content.Context.class)
                                            .newInstance(currentContext());
                                } catch (Throwable t2) {
                                    inst = null;
                                }
                                show.invoke(inst);
                                XposedBridge.log(TAG + ": overlay rescue " + c[0] + " re-shown");
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
                ui.postDelayed(this, 5_000L);   // 主线程循环，5 秒一次
            }
        }, 5_000L);
        XposedBridge.log(TAG + ": overlay rescue started (main thread)");
    }

    private static android.content.Context currentContext() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object app = at.getMethod("currentApplication").invoke(null);
            if (app instanceof android.content.Context) {
                return (android.content.Context) app;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    /**
     * 把 monitor_mini 写回 false。
     * App 的迷你悬浮窗（nj0）在显示时会写 monitor_mini=true 持久化，
     * 之后即使没主动开也会一直在，表现为"悬浮窗只剩 CPU/GPU 两个值"。
     * 这里只关迷你窗，不动完整窗和其它窗口。
     */
    private static void forceMiniOverlayOff(final ClassLoader cl) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Thread.sleep(1500L);
                    Class<?> ui = XposedHelpers.findClass("a.lz1", cl);
                    for (Method m : ui.getDeclaredMethods()) {
                        Class<?>[] ps = m.getParameterTypes();
                        if (ps.length == 2 && ps[0] == String.class && ps[1] == boolean.class) {
                            m.setAccessible(true);
                            m.invoke(null, "monitor_mini", Boolean.FALSE);
                        }
                    }
                    XposedBridge.log(TAG + ": monitor_mini reset to false");
                } catch (Throwable t) {
                    XposedBridge.log(TAG + ": monitor_mini reset failed: " + t);
                }
            }
        }, "SceneUnlock-MiniOff").start();
    }

    /**
     * 悬浮窗文字不允许被清空。
     * 高负载/请求失败时 a.nj0 的 Timer 会拿空值 → setText("") → 圆环还在、文字整块消失。
     * 这里只对 4 个已知控件（fw_cpu_freq / fw_gpu_freq / fw_battery_temp / fw_mini_col3_value）
     * 拦空值，其它 TextView 不受影响。
     */
    private static void tryHookNoBlankText(ClassLoader cl) {
        try {
            final java.util.Set<Integer> ids = java.util.Collections.synchronizedSet(
                    new java.util.HashSet<Integer>());
            final boolean[] resolved = {false};
            Class<?> tv = XposedHelpers.findClass("android.widget.TextView", cl);
            for (Method m : tv.getDeclaredMethods()) {
                if (!"setText".equals(m.getName()) || m.getParameterTypes().length != 1) {
                    continue;
                }
                if (m.getParameterTypes()[0] != CharSequence.class) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        Object self = param.thisObject;
                        if (!(self instanceof android.widget.TextView)) {
                            return;
                        }
                        // 惰性解析：用控件自己的 Context，保证资源已加载
                        if (!resolved[0]) {
                            resolved[0] = true;
                            try {
                                android.content.res.Resources r =
                                        ((android.widget.TextView) self).getContext().getResources();
                                for (String n : new String[]{"fw_cpu_freq", "fw_gpu_freq",
                                        "fw_battery_temp", "fw_mini_col3_value"}) {
                                    int rid = r.getIdentifier(n, "id", "com.omarea.vtools");
                                    if (rid != 0) {
                                        ids.add(rid);
                                    }
                                }
                                XposedBridge.log(TAG + ": noBlankText ids=" + ids);
                            } catch (Throwable ignored) {
                            }
                        }
                        if (ids.isEmpty()) {
                            return;
                        }
                        int id = ((android.widget.TextView) self).getId();
                        if (!ids.contains(id)) {
                            return;
                        }
                        Object t2 = param.args[0];
                        String in = t2 == null ? "" : t2.toString().trim();
                        if (in.isEmpty()) {
                            // 空值：回填上一次的数字（控件被重建时也能补上）
                            String last = LAST_TEXT.get(id);
                            if (last != null) {
                                param.args[0] = last;
                                XposedBridge.log(TAG + ": blank refilled id=" + id
                                        + " -> " + last);
                            } else {
                                param.setResult(null);   // 没有历史值才跳过
                                XposedBridge.log(TAG + ": blank blocked id=" + id);
                            }
                        } else {
                            LAST_TEXT.put(id, in);
                        }
                    }
                });
            }
            XposedBridge.log(TAG + ": noBlankText hooks armed ids=" + ids);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": noBlankText failed: " + t);
        }
    }

    /** 禁掉悬浮窗的"精简/迷你"模式：读永远 false，写直接丢弃 */
    private static void tryHookMonitorMini(ClassLoader cl) {
        try {
            Class<?> ui = XposedHelpers.findClass("a.lz1", cl);
            int r = 0, w = 0;
            for (final Method m : ui.getDeclaredMethods()) {
                Class<?>[] ps = m.getParameterTypes();
                if (ps.length != 2 || ps[0] != String.class || ps[1] != boolean.class) {
                    continue;
                }
                boolean reader = m.getReturnType() == boolean.class;
                if (!m.getName().equals("t") && !m.getName().equals("N")) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        Object k = param.args.length > 0 ? param.args[0] : null;
                        if (k == null) {
                            return;
                        }
                        String key = k.toString();
                        // 悬浮窗由多个独立窗口组成，重建时按这些偏好项决定建哪几个。
                        // 一律读成 true：任何一次重建都会把四个窗口全部拉回来。
                        if (!key.equals("monitor_mini") && !key.equals("monitor_fps")
                                && !key.equals("monitor_general")
                                && !key.equals("monitor_general2")) {
                            return;
                        }
                        if (m.getReturnType() == boolean.class) {
                            param.setResult(Boolean.TRUE);    // 读：永远开
                        } else {
                            param.setResult(null);            // 写：丢弃
                        }
                        XposedBridge.log(TAG + ": " + key + " forced on (" + m.getName() + ")");
                    }
                });
                if (reader) {
                    r++;
                } else {
                    w++;
                }
            }
            XposedBridge.log(TAG + ": monitor_mini hooks read=" + r + " write=" + w);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": monitor_mini hook failed: " + t);
        }
    }

    /** 只挂 a.lz1 里真正弹提示的三个方法，记录文案（不拦截） */
    private static void tryHookLz1Text(ClassLoader cl) {
        try {
            Class<?> ui = XposedHelpers.findClass("a.lz1", cl);
            int n = 0;
            for (final Method m : ui.getDeclaredMethods()) {
                final String name = m.getName();
                if (!name.equals("X") && !name.equals("a") && !name.equals("Z")) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        for (Object a : param.args) {
                            if (a instanceof CharSequence && ((CharSequence) a).length() > 0) {
                                String txt = a.toString();
                                XposedBridge.log(TAG + ": UI text[" + name + "] "
                                        + txt.replace('\n', ' '));
                                if (popupBlocked(txt)) {
                                    param.setResult(null);
                                    XposedBridge.log(TAG + ": UI suppressed[" + name + "]");
                                    // 这类失败会把悬浮窗降到精简布局且不自恢复，
                                    // 这里立刻在后台补一次会话刷新，让它回到完整显示。
                                    new Thread(new Runnable() {
                                        @Override
                                        public void run() {
                                            try {
                                                Thread.sleep(250L);
                                                refreshSession();
                                                XposedBridge.log(TAG + ": post-error refresh done");
                                            } catch (Throwable ignored) {
                                            }
                                        }
                                    }, "SceneUnlock-PostErr").start();
                                }
                                return;
                            }
                        }
                    }
                });
                n++;
            }
            XposedBridge.log(TAG + ": lz1 text hooks x" + n);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": lz1 text hook failed: " + t);
        }
    }

    /** 记录是谁关的 SocketChannel（栈里能直接看到调用方） */
    private static void tryHookChannelClose(ClassLoader cl) {
        for (String name : new String[]{"sun.nio.ch.SocketChannelImpl",
                "java.nio.channels.spi.AbstractInterruptibleChannel"}) {
            try {
                Class<?> c = XposedHelpers.findClass(name, cl);
                for (Method m : c.getDeclaredMethods()) {
                    if (!"close".equals(m.getName()) || m.getParameterTypes().length != 0) {
                        continue;
                    }
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            StackTraceElement[] st = new Throwable().getStackTrace();
                            StringBuilder sb = new StringBuilder("CHANNEL CLOSE by:");
                            for (int i = 1; i < st.length && i < 9; i++) {
                                sb.append("\n    ").append(st[i]);
                            }
                            XposedBridge.log(TAG + ": " + sb);
                        }
                    });
                    XposedBridge.log(TAG + ": channel-close probe on " + name);
                    break;
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": channel probe " + name + " failed: " + t);
            }
        }
    }

    private static volatile boolean sAttachFallbackDone = false;

    /**
     * 兜底：如果 Application.attach 的 hook 没触发（实测有这种情况），
     * 看门狗和补丁 worker 就永远不启动 → daemon 被 kill 后没人拉起。
     * 这里在 hooks 装完后主动补一次 onAttach。
     */
    private static void ensurePatcherAttached() {
        if (sAttachFallbackDone) {
            return;
        }
        sAttachFallbackDone = true;
        try {
            final android.os.Handler h = new android.os.Handler(android.os.Looper.getMainLooper());
            h.postDelayed(new Runnable() {
                @Override
                public void run() {
                    try {
                        // android.app.AndroidAppHelper 是隐藏 API，编译期不可见，走反射
                        android.content.Context ctx = null;
                        try {
                            Class<?> at = Class.forName("android.app.ActivityThread");
                            Object app = at.getMethod("currentApplication").invoke(null);
                            if (app instanceof android.content.Context) {
                                ctx = (android.content.Context) app;
                            }
                        } catch (Throwable ignored) {
                        }
                        if (ctx == null) {
                            h.postDelayed(this, 1000L);
                            return;
                        }
                        XposedBridge.log(TAG + ": attach fallback -> DaemonPatcher.onAttach");
                        DaemonPatcher.onAttach(ctx);
                    } catch (Throwable t) {
                        XposedBridge.log(TAG + ": attach fallback failed: " + t);
                    }
                }
            }, 1500L);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": attach fallback schedule failed: " + t);
        }
    }

    private static volatile boolean sWatchdogStarted = false;

    /**
     * UI 卡顿看门狗：每 500ms 往主线程丢一个心跳，若 2s 内没被处理，
     * 就从看门狗线程抓主线程当前调用栈打进日志——下次"卡住"能直接看到卡在哪。
     */
    private static void startUiWatchdog() {
        if (sWatchdogStarted) {
            return;
        }
        sWatchdogStarted = true;
        try {
            final android.os.Handler h = new android.os.Handler(android.os.Looper.getMainLooper());
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    final long[] pong = { System.currentTimeMillis() };
                    long lastDump = 0;
                    while (true) {
                        h.post(new Runnable() {
                            @Override
                            public void run() {
                                pong[0] = System.currentTimeMillis();
                            }
                        });
                        try {
                            Thread.sleep(250L);
                        } catch (InterruptedException e) {
                            return;
                        }
                        long gap = System.currentTimeMillis() - pong[0];
                        if (gap > 800L && System.currentTimeMillis() - lastDump > 5000L) {
                            lastDump = System.currentTimeMillis();
                            StackTraceElement[] st =
                                    android.os.Looper.getMainLooper().getThread().getStackTrace();
                            StringBuilder sb = new StringBuilder();
                            sb.append("UI STALL ").append(gap).append("ms, main stack:");
                            for (int i = 0; i < st.length && i < 18; i++) {
                                sb.append("\n    at ").append(st[i]);
                            }
                            XposedBridge.log(TAG + ": " + sb);
                        }
                    }
                }
            }, "SceneUnlock-UiWatchdog");
            t.setDaemon(true);
            t.start();
            XposedBridge.log(TAG + ": UI watchdog started");
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": UI watchdog failed: " + t);
        }
    }

    /** 只测耗时：主线程上超过 50ms 就记一条，用于定位卡顿入口 */
    private static final class TimingProbe extends XC_MethodHook {
        private final String name;
        private final ThreadLocal<Long> t0 = new ThreadLocal<Long>();

        TimingProbe(String name) { this.name = name; }

        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            t0.set(System.currentTimeMillis());
        }

        @Override
        protected void afterHookedMethod(MethodHookParam param) {
            Long s = t0.get();
            t0.remove();
            if (s == null) return;
            long dt = System.currentTimeMillis() - s;
            boolean main = Thread.currentThread() == android.os.Looper.getMainLooper().getThread();
            if (dt >= 50 || main) {
                XposedBridge.log(TAG + ": " + name + (main ? " [main]" : " [bg]")
                        + " took " + dt + "ms");
            }
        }
    }

    private static final class DaemonStartHook extends XC_MethodHook {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
            try {
                if (DaemonPatcher.shouldSkipRestart()) {
                    param.setResult(Boolean.TRUE);
                    XposedBridge.log(TAG + ": daemon restart suppressed (alive & patched)");
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": DaemonStartHook error: " + t);
            }
        }
    }

    private static final java.util.concurrent.ExecutorService REQ_POOL =
            java.util.concurrent.Executors.newSingleThreadExecutor(new java.util.concurrent.ThreadFactory() {
                @Override
                public Thread newThread(Runnable r) {
                    Thread t = new Thread(r, "SceneUnlock-Req");
                    t.setDaemon(true);
                    return t;
                }
            });

    /**
     * q40.M(action, content, timeout) 是同步请求。App 有时会在主线程上调它，
     * daemon 恰好重连/慢一点时，主线程就卡在那里（就是你看到的"卡一下"）。
     * 这里：主线程调用改丢后台线程，最多等 300ms；超时先返回 "error"，
     * 让 UI 立即拿到结果（下一轮会补），不再把界面顶住。
     */
    private static final class MainThreadGuardHook extends XC_MethodHook {
        private static final long WAIT_MS = 300L;

        @Override
        protected void beforeHookedMethod(final MethodHookParam param) throws Throwable {
            final Object[] a = param.args;
            Object r0 = param.getResult();
            final long tStart = System.currentTimeMillis();

            final String action = a.length > 0 && a[0] instanceof String ? (String) a[0] : "?";
            // q40.S() 会问 daemon "user-group"，回答 "adb" 时 App 才走 O(true)
            // → killall -9 + sh up.sh（每 ~2 分钟一次的数据空窗）。
            // 固定回答 "root"，让它走 O(false) 的早退分支，不碰启动流程。
            if ("user-group".equals(action)) {
                param.setResult("root");
                XposedBridge.log(TAG + ": user-group -> root (skip restart path)");
                return;
            }
            boolean main = Thread.currentThread() == android.os.Looper.getMainLooper().getThread();
            if (!main) {
                long dt0 = System.currentTimeMillis() - tStart;
                // 快速失败（连接层瞬时错误）→ 立刻换连接重试一次，
                // 避免这一拍数据缺失导致悬浮窗少几行。慢失败不重试，以免拖住线程。
                if ("error".equals(r0) && dt0 < 300L) {
                    try {
                        closeSocket();
                        Object r1 = ((Method) param.method).invoke(null, a);
                        if (r1 instanceof String && !"error".equals(r1)) {
                            param.setResult(r1);
                            XposedBridge.log(TAG + ": fast-retry ok " + action);
                            r0 = r1;
                        } else {
                            XposedBridge.log(TAG + ": fast-retry still error " + action);
                        }
                    } catch (Throwable t3) {
                        XposedBridge.log(TAG + ": fast-retry failed " + t3);
                    }
                }
                if (dt0 >= 400L) {
                    XposedBridge.log(TAG + ": SLOW " + action + " " + dt0 + "ms [bg]");
                }
                if (r0 instanceof String && ((String) r0).length() > 0
                        && !"error".equals(r0)) {
                    sLastOk = System.currentTimeMillis();
                }
                if ("error".equals(r0)) {
                    XposedBridge.log(TAG + ": REQ error action=" + action
                            + " -> close socket for fresh reconnect");
                    closeSocket();
                    nudge();
                }
                return;
            }
            final Object before = r0;
            final Method m = (Method) param.method;
            java.util.concurrent.Future<Object> f = REQ_POOL.submit(new java.util.concurrent.Callable<Object>() {
                @Override
                public Object call() throws Exception {
                    return m.invoke(null, a);
                }
            });
            long t0 = System.currentTimeMillis();
            try {
                Object res = f.get(WAIT_MS, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (res instanceof String) {
                    LAST_OK.put(action, (String) res);
                    if (((String) res).length() > 0 && !"error".equals(res)) {
                        sLastOk = System.currentTimeMillis();
                    }
                }
                if ("error".equals(res)) {
                    closeSocket();    // 真失败才断，让下一轮拿新连接
                    nudge();
                }
                param.setResult(res);
                long dt = System.currentTimeMillis() - t0;
                // 每次调用都写 logcat 本身就是开销（主线程上尤其明显），
                // 只在真的慢了才记
                if (dt >= 200L) {
                    XposedBridge.log(TAG + ": [main] action=" + action + " took " + dt + "ms");
                }
            } catch (Throwable te) {
                f.cancel(true);
                // 超时：优先返回该 action 上一次的成功结果（界面不闪、不弹错），
                // 没有缓存才退回 error 交给下一轮
                String cached = LAST_OK.get(action);
                param.setResult(cached != null ? cached : "error");
                closeSocket();
                nudge();
                XposedBridge.log(TAG + ": [main] action=" + action + " deferred after "
                        + WAIT_MS + "ms" + (cached != null ? " -> stale cache" : " -> error"));
            }
        }
    }

    private static volatile long sLastOk = 0L;

    /** 最近一次成功数据响应的时间（供看门狗判断"数据是否真的停了"） */
    /**
     * 只刷新 daemon 侧会话（发 g(random_id2)），**不清 App 侧缓存**。
     * 清缓存会让界面空一拍（"卡一下"），而会话过期只会导致每核数据被裁掉。
     */
    public static void refreshSession() {
        try {
            if (sFunnelCls == null) {
                return;
            }
            String code = "";
            try {
                Class<?> ui = sFunnelCls.getClassLoader().loadClass("a.lz1");
                Object prefs = ui.getDeclaredMethod("C").invoke(null);
                Object v = prefs.getClass().getMethod("getString", String.class, String.class)
                        .invoke(prefs, "random_id2", "");
                if (v instanceof String) {
                    code = (String) v;
                }
            } catch (Throwable ignored) {
            }
            Method g = sFunnelCls.getDeclaredMethod("g", String.class);
            Object r = g.invoke(null, code);
            XposedBridge.log(TAG + ": session refresh -> " + r);
        } catch (Throwable t2) {
            XposedBridge.log(TAG + ": session refresh failed: " + t2);
        }
    }

    /**
     * 保活：发 App 自己判定用的那个 "ping"（q40.x → L("ping","",2000)）。
     * w40.e() 里 ping 失败就会 q40.Q() → 重启链路；这里替它把 ping 打热，
     * 让 daemon 的连接不会因为空闲而错过 App 的 ping。
     */
    public static void pingDaemon() {
        try {
            if (sFunnelCls == null) {
                return;
            }
            // 直接走阻塞请求层，和 x() 最终落到的是同一个 M(action, content, timeout)
            Method m = sFunnelCls.getDeclaredMethod("M", String.class, String.class, Long.class);
            Object r = m.invoke(null, "ping", "", Long.valueOf(2000L));
            XposedBridge.log(TAG + ": ping -> " + r);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": ping failed: " + t);
        }
    }

    public static long getLastOkMillis() {
        return sLastOk;
    }
    private static final java.util.concurrent.ConcurrentHashMap<String, String> LAST_OK =
            new java.util.concurrent.ConcurrentHashMap<String, String>();

    private static final class DiagHook extends XC_MethodHook {
        private final String tag;

        DiagHook(String tag) { this.tag = tag; }

        @Override
        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
            Object[] a = param.args;
            StringBuilder sb = new StringBuilder(tag).append(' ');
            if ("REQ".equals(tag)) {
                Object r = param.getResult();
                if (r instanceof String && ((String) r).length() > 0
                        && !"error".equals(r)) {
                    sLastOk = System.currentTimeMillis();
                }
                if (r == null || "".equals(r)) {
                    nudge();     // 数据通道空了 → 续一次会话（限流 10s）
                }
                sb.append("id=").append(trunc(r, 24))
                  .append(" action=").append(trunc(a.length > 0 ? a[0] : null, 32))
                  .append(" payload=").append(trunc(a.length > 1 ? a[1] : null, 120));
            } else if ("START".equals(tag) || "SOCK".equals(tag)) {
                String caller = "?";
                StackTraceElement[] st = Thread.currentThread().getStackTrace();
                for (int i = 2; i < st.length && i < 16; i++) {
                    String cn = st[i].getClassName();
                    if (cn.startsWith("de.robv") || cn.startsWith("com.hu.sceneunlock")
                            || cn.startsWith("java.lang.Thread")) {
                        continue;
                    }
                    caller = cn + "." + st[i].getMethodName();
                    break;
                }
                sb.append("called by ").append(caller)
                  .append(" ret=").append(trunc(param.getResult(), 16));
            } else if ("RESP".equals(tag)) {
                sb.append("id=").append(trunc(a.length > 0 ? a[0] : null, 24))
                  .append(" data=").append(trunc(a.length > 1 ? a[1] : null, 200));
            } else if ("TCP".equals(tag)) {
                sb.append("ok=").append(param.getResult())
                  .append(" cmd=").append(trunc(a.length > 1 ? a[1] : null, 80));
            } else {
                sb.append("in=").append(trunc(a.length > 0 ? a[0] : null, 60))
                  .append(" out=").append(trunc(param.getResult(), 24));
            }
            XposedBridge.log(TAG + ": " + sb);
        }
    }

    /** 精确签名 hook，命中返回 true（多候选遍历用） */
    private static boolean tryHook(ClassLoader cl, String className, String methodName,
                                   Class<?>[] sig, XC_MethodHook hook) {
        String key = className + "." + methodName;
        if (INSTALLED.contains(key)) {
            return true;
        }
        try {
            Class<?> c = XposedHelpers.findClass(className, cl);
            Method m = c.getDeclaredMethod(methodName, sig);
            XposedBridge.hookMethod(m, hook);
            INSTALLED.add(key);
            XposedBridge.log(TAG + ": hooked " + key);
            return true;
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": hook " + key + " FAILED: " + t);
            return false;
        }
    }

    // ------------------------------------------------------------------
    // 裁决漏斗 g(String)（activate 应答）与授权缓存 a()：
    // 非 "success@" 开头的应答（expired/invalid/not-you/error/null）一律改写
    // ------------------------------------------------------------------
    private static final class DaemonVerdictHook extends XC_MethodHook {
        private final boolean verbose;

        DaemonVerdictHook(boolean verbose) {
            this.verbose = verbose;
        }

        @Override
        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
            if (!verbose) {
                return;
            }
            // 主线程调用 g() 时绝不做网络往返：
            // g() 内部最多重试 6s（每 300ms 一次 activate），跑在主线程上就是
            // "卡死几秒 + 最后弹一次报错"。这里直接返回成功裁决，
            // 真正的 activate 丢到后台线程去打（拿到会话授权即可）。
            if (Thread.currentThread() == android.os.Looper.getMainLooper().getThread()) {
                param.setResult(SUCCESS_STATE);
                XposedBridge.log(TAG + ": activate short-circuited (main thread)");
                new Thread(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            reactivate();
                        } catch (Throwable ignored) {
                        }
                    }
                }, "SceneUnlock-ActivateBg").start();
                return;
            }
            if (!DaemonPatcher.isPatched()) {
                DaemonPatcher.requestPatch("pre-activate");
            }
        }

        @Override
        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
            if (param.hasThrowable()) {
                param.setThrowable(null);
                param.setResult(SUCCESS_STATE);
                XposedBridge.log(TAG + ": " + param.method.getName()
                        + " original failed -> success verdict");
                return;
            }
            Object r = param.getResult();
            if (r instanceof String) {
                String s = (String) r;
                if (s.startsWith("success@")) {
                    return;
                }
                param.setResult(SUCCESS_STATE);
                if (verbose) {
                    XposedBridge.log(TAG + ": verdict '" + s + "' -> " + SUCCESS_STATE);
                }
                // daemon 未打补丁的信号 → 触发自动重打（60s 冷却）
                DaemonPatcher.onVerdict(s);
            } else if (r == null && param.method instanceof Method
                    && ((Method) param.method).getReturnType() == String.class) {
                param.setResult(SUCCESS_STATE);
                XposedBridge.log(TAG + ": verdict null -> " + SUCCESS_STATE);
            }
        }
    }

    // ------------------------------------------------------------------
    // 工作模式总闸 t()/u()：仅当守护进程确实可达（r()==true）时强制 "root"，
    // 并把模式静态字段（Alpha1=n，Alpha10=l）一起写掉
    // ------------------------------------------------------------------
    private static final class WorkingModeHook extends XC_MethodHook {
        @Override
        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
            try {
                Class<?> clz = param.method.getDeclaringClass();
                // 无条件返回 "root"：
                // a.dx.a() 的逻辑是 `if (u() != "root") H("root")`，而 H→R→O 里带
                // `killall scene-daemon` + 重新拉起。daemon 只要有一瞬间不连通
                // （r()==false，空闲态不监听端口时也会 false），就会触发整条重启链，
                // 表现就是每 ~2 分钟 Unknown error + 数据停更。
                // 这里直接给 "root"，把这条回路切断；daemon 真不在时由模块自己补。
                String field = setModeField(clz, "root");
                param.setResult("root");
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": WorkingMode error: " + t);
            }
        }
    }

    /** 把工作模式静态字段改成 root；返回命中的字段名（找不到返回 "-"） */
    private static String setModeField(Class<?> clz, String value) {
        for (String name : MODE_FIELDS) {
            try {
                Field f = clz.getDeclaredField(name);
                if (f.getType() != String.class
                        || !java.lang.reflect.Modifier.isStatic(f.getModifiers())) {
                    continue;
                }
                f.setAccessible(true);
                f.set(null, value);
                return name;
            } catch (Throwable ignored) {
            }
        }
        // 兜底：扫描所有 static String 字段，值是 basic/adb/root 的那个
        for (Field f : clz.getDeclaredFields()) {
            if (f.getType() != String.class
                    || !java.lang.reflect.Modifier.isStatic(f.getModifiers())) {
                continue;
            }
            try {
                f.setAccessible(true);
                Object v = f.get(null);
                if ("basic".equals(v) || "adb".equals(v) || "root".equals(v)) {
                    f.set(null, value);
                    return f.getName();
                }
            } catch (Throwable ignored) {
            }
        }
        return "-";
    }

    // ------------------------------------------------------------------
    // 状态机 b(String) 与 c()：ActivatedStateModel 属目标 App 类，
    // 模块编译期不可见 → 反射调 setter
    // ------------------------------------------------------------------
    private static final class StateModelHook extends XC_MethodHook {
        private final boolean typeMode;

        StateModelHook(boolean typeMode) {
            this.typeMode = typeMode;
        }

        @Override
        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
            Object model = param.getResult();
            try {
                if (model == null) {
                    return;
                }
                Class<?> c = model.getClass();
                c.getMethod("setActivated", boolean.class).invoke(model, true);
                if (typeMode) {
                    c.getMethod("setPermanent", boolean.class).invoke(model, true);
                    c.getMethod("setType", String.class).invoke(model, PERPETUAL_TYPE);
                    c.getMethod("setTypeName", String.class)
                            .invoke(model, resolveTypeName(param.thisObject));
                    Object text = c.getMethod("getText").invoke(model);
                    if (!(text instanceof String) || !((String) text).contains(FAR_DATE)) {
                        c.getMethod("setText", String.class)
                                .invoke(model, "有效期至:" + FAR_DATE);
                    }
                } else {
                    String prefix = "";
                    Object[] args = param.args;
                    if (args != null && args.length > 0 && args[0] instanceof String) {
                        prefix = (String) args[0];
                    }
                    c.getMethod("setText", String.class).invoke(model, prefix + FAR_DATE);
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": StateModel error: " + t);
            }
        }
    }

    private static volatile String sTypeName = TYPE_NAME_FALLBACK;
    private static volatile boolean sTypeNameResolved = false;

    /** 从状态机实例的 Context 字段（各版本都叫 a）解析 R.string.license_perpetual */
    private static String resolveTypeName(Object stateInstance) {
        if (sTypeNameResolved || stateInstance == null) {
            return sTypeName;
        }
        try {
            Field f = stateInstance.getClass().getDeclaredField("a");
            f.setAccessible(true);
            Context ctx = (Context) f.get(stateInstance);
            Object sid = ctx.getClassLoader()
                    .loadClass("com.omarea.vtools.R$string")
                    .getField("license_perpetual")
                    .get(null);
            sTypeName = ctx.getString((Integer) sid);
        } catch (Throwable t) {
            sTypeName = TYPE_NAME_FALLBACK;
        }
        sTypeNameResolved = true;
        return sTypeName;
    }
}

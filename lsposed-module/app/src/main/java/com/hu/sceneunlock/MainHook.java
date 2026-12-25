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
 *   N1 2026.12 Alpha8  : w50.g/u/M, ew.a,       g3.b/c, v22, t90, gf1.p/mf1, um/ym, ml0..bn0
 *   N1 2026.12 Alpha7  : y50.g/u/M, gw.a,       g3.b/c, w22, v90, md1.t/pf1, xm/bn, pl0..en0
 *   N1 2026.12 Alpha6  : u50.g/u/M, fw.a,       g3.b/c, l22, r90, fd1.t/gf1, wm/an, kl0..zm0
 *   N1 2026.12 Alpha3  : a50.g/u/M, kv.a,      f3.b/c, o02, y80, ob1/od1, bm/fm, wj0..ol0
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
                        {"a.w50", "g"},   // 2026.12 Alpha8
            {"a.y50", "g"},   // 2026.12 Alpha7
            {"a.u50", "g"},   // 2026.12 Alpha6
{"a.a50", "g"},   // 2026.12 Alpha3
            {"a.q40", "g"},   // 2026.12 Alpha1
            {"a.s10", "g"},   // 2026.10 Alpha10
            {"a.zz", "g"},    // 2026.09 Alpha8
    };
    /** 工作模式 getter t()/u() -> String */
    private static final String[][] CAND_MODE = {
                        {"a.w50", "u"},   // 2026.12 Alpha8
            {"a.y50", "u"},   // 2026.12 Alpha7
            {"a.u50", "u"},   // 2026.12 Alpha6
{"a.a50", "u"},   // 2026.12 Alpha3
            {"a.q40", "u"},
            {"a.s10", "t"},
            {"a.zz", "t"},
    };
    /** 授权缓存取值 a() -> String（d3 继承 dv） */
    private static final String[][] CAND_CACHE = {
                        {"a.ew", "a"},    // 2026.12 Alpha8
            {"a.gw", "a"},    // 2026.12 Alpha7
            {"a.fw", "a"},    // 2026.12 Alpha6
{"a.kv", "a"},    // 2026.12 Alpha3
            {"a.dv", "a"},
            {"a.ns", "a"},
            {"a.vq", "a"},
    };
    /** 状态机 ActivatedStateModel b(String) */
    private static final String[][] CAND_STATE_B = {
                        {"a.g3", "b"},    // 2026.12 Alpha8
            {"a.g3", "b"},    // 2026.12 Alpha7
            {"a.g3", "b"},    // 2026.12 Alpha6
{"a.f3", "b"},    // 2026.12 Alpha3
            {"a.e3", "b"},
            {"a.a3", "b"},
            {"a.b3", "b"},
    };
    /** 状态机 c() 授权档位 */
    private static final String[][] CAND_STATE_C = {
                        {"a.g3", "c"},    // 2026.12 Alpha8
            {"a.g3", "c"},    // 2026.12 Alpha7
            {"a.g3", "c"},    // 2026.12 Alpha6
{"a.f3", "c"},    // 2026.12 Alpha3
            {"a.e3", "c"},
            {"a.a3", "c"},
            {"a.b3", "c"},
    };
    /** daemon 请求封装 M(String,String,Long)（诊断） */
    private static final String[][] CAND_REQ = {
                        {"a.w50", "M"},   // 2026.12 Alpha8
            {"a.y50", "M"},   // 2026.12 Alpha7
            {"a.u50", "M"},   // 2026.12 Alpha6
{"a.a50", "M"},   // 2026.12 Alpha3
            {"a.q40", "M"},
            {"a.s10", "M"},
            {"a.zz", "M"},
    };
    /** Toast / 对话框辅助类 */
    private static final String[] CAND_UI = {"a.v22", "a.w22", "a.l22", "a.o02", "a.lz1", "a.js1"};
    /** 兑换响应分发器：a(Context, X, String, ExchangeResponse) */
    private static final String[][] CAND_EXCHANGE = {
                        {"a.t90", "a"},   // 2026.12 Alpha8
            {"a.v90", "a"},   // 2026.12 Alpha7
            {"a.r90", "a"},   // 2026.12 Alpha6
{"a.y80", "a"},   // 2026.12 Alpha3
            {"a.o80", "a"},
            {"a.p50", "a"},
    };

    /** 工作模式静态字段候选名（各版本漂移） */
    private static final String[] MODE_FIELDS = {"n", "l", "m", "f"};

    /** 调度来源判断类（Alpha3=a.ob1，Alpha1=a.ua1）的 v() 候选 */
    private static final String[][] CAND_SOURCE = {
            {"a.gf1", "p"},   // 2026.12 Alpha8
            {"a.md1", "t"},   // 2026.12 Alpha7
            {"a.fd1", "t"},   // 2026.12 Alpha6
            {"a.ob1", "v"},   // 2026.12 Alpha3
            {"a.ua1", "v"},   // 2026.12 Alpha1
    };
    /** 调度来源缓存类的静态字段 b（Alpha3=a.od1，Alpha1=a.uc1） */
    private static final String[] CAND_SOURCE_CACHE = {"a.mf1", "a.pf1", "a.gf1", "a.od1", "a.uc1"};

    private static Class<?> findAnyClass(ClassLoader cl, String[] names) {
        for (String n : names) {
            try {
                return XposedHelpers.findClass(n, cl);
            } catch (Throwable ignored) {
            }
        }
        return null;
    }


    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpp) throws Throwable {
        if (!TARGET_PKG.equals(lpp.packageName)) {
            return;
        }
        installAll(lpp.classLoader);
    }

    /** 拿宿主 Context（供 daemon 自动补丁释放 assets 用）。
     *  魔改 LSPosed 的 legacy XposedHelpers 缺 findAndHookMethod 变体，
     *  必须用 findClass + hookMethod 组合。 */
    private static synchronized void installAll(ClassLoader cl) {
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

        // daemon 生命周期探针：谁在拉起 / 谁在关 socket / 谁在重连
        // 拦截 O(boolean)：App 的 KeepAliveService 会周期性 killall+重开 daemon，
        // 把会话授权打断（Unknown error + 数据停更）。只有"当前 daemon 已被补过"才拦，
        // 真没 daemon 时放行让它自己拉起来。
        new Thread(new Runnable() {
            @Override
            public void run() {
                probePowercfg();
            }
        }, "SceneUnlock-ProbeCfg").start();
        tryHookPowercfgProbe(cl);

        tryHookForceNonAdbStart(cl);

        // ---- 服务器侧重验弹窗抑制 ----
        // forceMiniOverlayOff(cl);   // 用户要求不改：不做任何偏好写入
        tryHookProcessIcon(cl);
        ensurePatcherAttached();
        // UI/弹窗类钩子延后 300ms 安装：不占启动关键路径（此时激活判决已被短路，启动阶段不会弹 Unknown error）
        final ClassLoader uiCl = cl;
        try {
            new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(new Runnable() {
                @Override
                public void run() {
                    tryHookNoBlankText(uiCl);
                    tryHookLz1Text(uiCl);
                    tryHookToast(uiCl);
                    tryHookServerDispatch(uiCl);
                    tryHookPopupFilter(uiCl);
                    tryHookOverlayRevive(uiCl);
                }
            }, 300L);
        } catch (Throwable t) {
            tryHookNoBlankText(uiCl);
            tryHookLz1Text(uiCl);
            tryHookToast(uiCl);
            tryHookServerDispatch(uiCl);
            tryHookPopupFilter(uiCl);
        }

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
            boolean prefsLoaded = false;
            ClassLoader cl = sFunnelCls.getClassLoader();
            for (String uiName : CAND_UI) {
                try {
                    Class<?> ui = cl.loadClass(uiName);
                    Method prefsM = ui.getDeclaredMethod("C");
                    Object prefs = prefsM.invoke(null);
                    Method get = prefs.getClass().getMethod("getString", String.class, String.class);
                    Object v = get.invoke(prefs, "random_id2", "");
                    if (v instanceof String) {
                        code = (String) v;
                    }
                    prefsLoaded = true;
                    break;
                } catch (Throwable ignored) {
                }
            }
            if (!prefsLoaded) {
                XposedBridge.log(TAG + ": reactivate prefs read failed");
            }
            // 注意：这里绝对不能调 h() 关连接。
            // h() 会让正在读的 ir1 线程抛 AsynchronousCloseException，
            // App 收到 onDisconnect → tryReconnect → 数据断一拍（正是"卡一下"）。
            // g() 自己会复用现有连接，不需要先关。
            Method g = sFunnelCls.getDeclaredMethod("g", String.class);
            Object r = g.invoke(null, code);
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

    /**
     * 悬浮窗组件自愈：这些悬浮窗类用静态 flag / 静态 View 字段做「已显示」判断
     * （if (flag) return）。系统在锁屏久了/权限变化后会把 window 摘掉，但静态 flag
     * 还是 TRUE（或静态 View 非空但已 detached）→ 再调 show 直接 return，窗口不再重挂。
     * 这里在 show 前检测静态 View 是否还 attached：不在了就把静态 flag/View 清掉，
     * 让原版 show 逻辑重新走一遍（不写偏好、不会多开窗口，因为只有一个实例在挂）。
     */
    /**
     * 进程管理图标修复：进程列表的适配器（ul/q、yl/a、ProcessGroupView/e）都用
     * 「进程名含点 → 非 Android 应用」判成 Linux 进程，导致全显示企鹅图标。
     * 在判定方法前：进程名去掉 ":xxx" 后是已安装包名（getApplicationInfo 成功）→ 直接 true，
     * 走原版图标加载（uq.e1(pkg)）与 friendlyName 解析。
     */
    private static void tryHookProcessIcon(ClassLoader cl) {
        final String[][] table = {
                {"a.um", "q", "f"},    // 2026.12 Alpha8 进程管理列表
                {"a.ym", "a", "c"},    // 2026.12 Alpha8 主页 CPU 榜
                {"a.xm", "q", "f"},    // 2026.12 Alpha7 进程管理列表
                {"a.bn", "a", "c"},    // 2026.12 Alpha7 主页 CPU 榜
                {"a.wm", "q", "f"},    // 2026.12 Alpha6 进程管理列表
                {"a.an", "a", "c"},    // 2026.12 Alpha6 主页 CPU 榜
                {"a.bm", "q", "f"},    // 2026.12 Alpha3 进程管理列表
                {"a.fm", "a", "c"},    // 2026.12 Alpha3 主页 CPU 榜
                {"a.ul", "q", "f"},    // 2026.12 Alpha1
                {"a.yl", "a", "c"},
                {"com.omarea.ui.procs.ProcessGroupView", "e", ""},
        };
        android.content.Context appCtx = null;
        try {
            Object app = Class.forName("android.app.ActivityThread")
                    .getMethod("currentApplication").invoke(null);
            if (app instanceof android.content.Context) {
                appCtx = (android.content.Context) app;
            }
        } catch (Throwable ignored) {
        }
        final android.content.Context ctxRef = appCtx;
        for (final String[] t : table) {
            final Class<?> k;
            try {
                k = XposedHelpers.findClass(t[0], cl);
            } catch (Throwable notFound) {
                continue;   // 别的版本才有的类
            }
            try {
                final Class<?> pic = XposedHelpers.findClass("com.omarea.model.ProcessInfo", cl);
                int n = 0;
                for (final Method m : k.getDeclaredMethods()) {
                    if (!t[1].equals(m.getName()) || m.getParameterTypes().length != 1
                            || m.getParameterTypes()[0] != pic) {
                        continue;
                    }
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                Object pi = param.args[0];
                                Object no = XposedHelpers.getObjectField(pi, "name");
                                String name = no == null ? null : no.toString();
                                if (name == null || name.length() == 0) {
                                    return;
                                }
                                int idx = name.indexOf(':');
                                String pkg = idx > 0 ? name.substring(0, idx) : name;
                                Object ctx = ctxRef;
                                if (ctx == null) {
                                    Object self = param.thisObject;
                                    if (t[2] != null && t[2].length() > 0) {
                                        try {
                                            ctx = XposedHelpers.getObjectField(self, t[2]);
                                        } catch (Throwable ta) {
                                        }
                                    }
                                    if (ctx == null) {
                                        try {
                                            ctx = ((android.view.View) self).getContext();
                                        } catch (Throwable ta) {
                                        }
                                    }
                                }
                                if (ctx == null) {
                                    return;
                                }
                                Object ai = null;
                                try {
                                    Object pm = ((android.content.Context) ctx).getPackageManager();
                                    ai = pm.getClass()
                                            .getMethod("getApplicationInfo", String.class, int.class)
                                            .invoke(pm, pkg, 0);
                                } catch (Throwable t4) {
                                }
                                if (ai != null) {
                                    param.setResult(Boolean.TRUE);
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
                    n++;
                }
                if (n > 0) {
                }
            } catch (Throwable t2) {
                XposedBridge.log(TAG + ": process icon hook failed " + t[0] + ": " + t2);
            }
        }
    }

    private static void tryHookOverlayRevive(ClassLoader cl) {
        final java.util.HashSet<String> done = new java.util.HashSet<String>();
        final String[][] table = {
                {"a.ml0", "b", "B", "C"},   // 2026.12 Alpha8 迷你悬浮窗
                {"a.al0", "b", "e", "f"},   // 2026.12 Alpha8 通用悬浮窗2 (FloatMonitorRender)
                {"a.bl0", "b", "D", "E"},   // 2026.12 Alpha8 通用悬浮窗 (fw_monitor)
                {"a.hl0", "c", "o", "p"},   // 2026.12 Alpha8 FPS 悬浮窗
                {"a.gn0", "c", "h", "i"},   // 2026.12 Alpha8 温度悬浮窗
                {"a.bn0", "b", null, "h"},  // 2026.12 Alpha8 进程悬浮窗
                {"a.pl0", "b", "B", "C"},   // 2026.12 Alpha7 迷你悬浮窗
                {"a.dl0", "b", "e", "f"},   // 2026.12 Alpha7 通用悬浮窗2 (FloatMonitorRender)
                {"a.el0", "b", "D", "E"},   // 2026.12 Alpha7 通用悬浮窗 (fw_monitor)
                {"a.kl0", "c", "o", "p"},   // 2026.12 Alpha7 FPS 悬浮窗
                {"a.jn0", "c", "h", "i"},   // 2026.12 Alpha7 温度悬浮窗
                {"a.en0", "b", null, "h"},  // 2026.12 Alpha7 进程悬浮窗
                {"a.kl0", "b", "B", "C"},   // 2026.12 Alpha6 迷你悬浮窗
                {"a.yk0", "b", "e", "f"},   // 2026.12 Alpha6 通用悬浮窗2 (FloatMonitorRender)
                {"a.zk0", "b", "D", "E"},   // 2026.12 Alpha6 通用悬浮窗 (fw_monitor)
                {"a.fl0", "c", "o", "p"},   // 2026.12 Alpha6 FPS 悬浮窗
                {"a.en0", "c", "h", "i"},   // 2026.12 Alpha6 温度悬浮窗
                {"a.zm0", "b", null, "h"},  // 2026.12 Alpha6 进程悬浮窗
                {"a.wj0", "b", "B", "C"},   // 2026.12 Alpha3 迷你悬浮窗
                {"a.lj0", "b", "e", "f"},   // 通用悬浮窗 2 (FloatMonitorRender)
                {"a.mj0", "b", "D", "E"},   // 通用悬浮窗 (fw_monitor)
                {"a.rj0", "c", "o", "p"},   // FPS 悬浮窗
                {"a.tl0", "c", "h", "i"},   // 温度悬浮窗
                {"a.ol0", "b", null, "h"},  // 进程悬浮窗
                {"a.nj0", "b", "B", "C"},   // 2026.12 Alpha1
                {"a.bj0", "b", "e", "f"},
                {"a.cj0", "b", "D", "E"},
                {"a.ij0", "c", "o", "p"},
                {"a.kl0", "c", "h", "i"},
                {"a.fl0", "b", null, "h"},
        };
        for (final String[] t : table) {
            if (done.contains(t[0])) {
                continue;
            }
            final Class<?> k;
            try {
                k = XposedHelpers.findClass(t[0], cl);
            } catch (Throwable notFound) {
                continue;   // 别的版本才有的类
            }
            try {
                final String flagName = t[2];
                final String viewName = t[3];
                // 版本候选表里同名类可能是别的东西：只认带这两个静态字段的那个
                Field vf0 = k.getDeclaredField(viewName);
                if (!java.lang.reflect.Modifier.isStatic(vf0.getModifiers())) {
                    continue;
                }
                if (flagName != null) {
                    Field ff0 = k.getDeclaredField(flagName);
                    if (!java.lang.reflect.Modifier.isStatic(ff0.getModifiers())) {
                        continue;
                    }
                }
                int n = 0;
                for (final Method m : k.getDeclaredMethods()) {
                    if (!m.getName().equals(t[1]) || m.getParameterTypes().length != 0) {
                        continue;
                    }
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                Field vf = k.getDeclaredField(viewName);
                                vf.setAccessible(true);
                                Object v = vf.get(null);
                                boolean dead;
                                if (v == null) {
                                    dead = true;
                                } else if (v instanceof android.view.View) {
                                    android.view.View vw = (android.view.View) v;
                                    // addView 后 isAttachedToWindow 要到下次 traversal 才为真，
                                    // 这期间父 View（ViewRootImpl）/窗口 token 已就绪，不能算死，
                                    // 否则同一帧里的第二次 show 会再建一个窗口 → 两个悬浮窗。
                                    dead = !(vw.isAttachedToWindow()
                                            || vw.getParent() != null
                                            || vw.getWindowToken() != null);
                                } else {
                                    dead = false;
                                }
                                if (!dead) {
                                    return;
                                }
                                vf.set(null, null);
                                if (flagName != null) {
                                    Field ff = k.getDeclaredField(flagName);
                                    ff.setAccessible(true);
                                    if (ff.getType() == boolean.class) {
                                        ff.setBoolean(null, false);
                                    } else {
                                        ff.set(null, Boolean.FALSE);
                                    }
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    });
                    n++;
                }
                if (n > 0) {
                    done.add(t[0]);
                }
            } catch (Throwable t2) {
                if (!(t2 instanceof NoSuchFieldException)) {   // 同名的别版本类，字段对不上就跳过
                    XposedBridge.log(TAG + ": overlay revive failed " + t[0] + ": " + t2);
                }
            }
        }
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
                return true;
            }
            XposedBridge.log(TAG + ": hook " + key + " NOT FOUND");
            return false;
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": hook " + key + " FAILED: " + t);
            return false;
        }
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
    /**
     * q40.U(long) 是"daemon 是否在线"的 ping。
     * O() 里 U(32L) 成功且 A==3 时直接 return，永远走不到 killall + up.sh 那条重启路径；
     * 我们这套的 daemon 会话是伪造的，ping 偶尔返回 false → 掉进 root 分支 → 杀 daemon 重启
     * （实测每 ~126 秒一次、数据断 1.7~2.2 秒）。
     * 这里：只要进程真的活着，就强制返回 true。
     */
    /**
     * 在命令参数层把 up.sh 换成我们的副本（保留 PID 握手、去掉 killall -9）。
     * 覆盖 Runtime.exec 各重载与 ProcessBuilder.start。
     */
    /**
     * q40.O(boolean) 的 true 分支才是"写 killall scene-daemon + sh up.sh"那条路
     * （R() 里 O(str2.equals("adb"))，su 形态被判成 adb 时触发）。
     * 我们的 q40.u() hook 强制 root，但 S() 偶尔仍返回 "adb" → 每 ~2 分钟杀一次 daemon。
     * 这里把参数强制成 false：走 U(32) + 状态判断的非 adb 分支，不碰 killall。
     */
    private static void tryHookForceNonAdbStart(ClassLoader cl) {
        Class<?> q = sFunnelCls != null ? sFunnelCls : findAnyClass(cl, new String[]{"a.w50", "a.y50", "a.u50", "a.a50", "a.q40"});
        if (q == null) {
            XposedBridge.log(TAG + ": O hook: funnel class not found");
            return;
        }
        try {
            int n = 0;
            for (Method m : q.getDeclaredMethods()) {
                if (!"O".equals(m.getName()) || m.getParameterTypes().length != 1
                        || m.getParameterTypes()[0] != boolean.class) {
                    continue;
                }
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        boolean aliveNow = pidsAlive();
                        if (!aliveNow) {
                            // 空闲的 daemon 不监听 14754，端口探活会误判：补一次真实 pgrep
                            aliveNow = DaemonPatcher.isAliveNow();
                        }
                        if (aliveNow) {
                            param.setResult(Boolean.TRUE);
                            return;
                        }
                        // daemon 不在：直接 nohup 自带二进制（比 up.sh 快），等到端口起来后跳过原版 O()
                        if (DaemonPatcher.fastStartAndWait(1500L)) {
                            param.setResult(Boolean.TRUE);
                            return;
                        }
                        if (Boolean.TRUE.equals(param.args[0])) {
                            param.args[0] = Boolean.FALSE;
                        }
                    }
                });
                n++;
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": q40.O hook failed: " + t);
        }
    }

    /**
     * 把 q40.A（1=空闲 2=启动中 3=已连接 4=?）维持在 3。
     * O() / R() 里只有 A==1 才会去 killall + up.sh；保持 3 就等于"daemon 一直是好的"，
     * App 不会再去重启它（正版正是这个状态，所以不会出现每 2 分钟的换代）。
     */
    /**
     * daemon 是否可用：**不要用 /proc**（普通 App 读不到 root 进程的 cmdline，
     * 实测 pidsAlive() 永远返回 false，导致 O() 短路从未生效 → App 照常跑 up.sh → killall -9）。
     * 这里用本机端口探活，任何 App 都能做。
     */
    static boolean pidsAlive() {
        // 快路径：端口在听 → 一定活着（不 fork su）
        java.net.Socket so = null;
        try {
            so = new java.net.Socket();
            so.connect(new java.net.InetSocketAddress("127.0.0.1", 14754), 250);
            return true;
        } catch (Throwable ignored) {
        } finally {
            try { if (so != null) so.close(); } catch (Throwable ignored) { }
        }
        // 慢路径：daemon 空闲时不监听，改问 DaemonPatcher 的缓存判活
        // （它 10 秒缓存一次 su pgrep）。这里不能再自己 fork su——
        // daemon 缺失时 O() 会被高频调用，su 打爆后连补丁都起不来（实测 su rc=1 69 次）。
        try {
            return DaemonPatcher.isDaemonAliveCached();
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * 广谱兜底：把 a.lz1（Toast/对话框辅助）里**所有** static 方法都挂上，
     * 只要参数里出现 CharSequence：
     *   - 一律把文案写进日志（便于定位到底是哪句提示）
     *   - 命中黑名单就整条吞掉（setResult(null)）
     */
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
                            if (popupBlocked(txt)) {
                                param.setResult(null);
                            }
                        }
                    });
                }
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": toast hook FAILED: " + t);
        }
    }

    /** 是否是"杀掉 scene-daemon"的命令（兼容 killall -9 / pkill -f 等写法） */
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
    /**
     * 把 monitor_mini 写回 false。
     * App 的迷你悬浮窗（nj0）在显示时会写 monitor_mini=true 持久化，
     * 之后即使没主动开也会一直在，表现为"悬浮窗只剩 CPU/GPU 两个值"。
     * 这里只关迷你窗，不动完整窗和其它窗口。
     */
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
                            } else {
                                param.setResult(null);   // 没有历史值才跳过
                            }
                        } else {
                            LAST_TEXT.put(id, in);
                        }
                    }
                });
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": noBlankText failed: " + t);
        }
    }

    /** 禁掉悬浮窗的"精简/迷你"模式：读永远 false，写直接丢弃 */
    /** 只挂 a.lz1 里真正弹提示的三个方法，记录文案（不拦截） */
    private static void tryHookLz1Text(ClassLoader cl) {
        for (String uiName : CAND_UI) {
        try {
            Class<?> ui = XposedHelpers.findClass(uiName, cl);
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
                                if (popupBlocked(txt)) {
                                    param.setResult(null);
                                    // 这类失败会把悬浮窗降到精简布局且不自恢复，
                                    // 这里立刻在后台补一次会话刷新，让它回到完整显示。
                                    new Thread(new Runnable() {
                                        @Override
                                        public void run() {
                                            try {
                                                Thread.sleep(250L);
                                                refreshSession();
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
            if (n > 0) {
                return;
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": lz1 text hook failed: " + t);
        }
        }
    }

    /** 记录是谁关的 SocketChannel（栈里能直接看到调用方） */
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
                            h.postDelayed(this, 200L);
                            return;
                        }
                        DaemonPatcher.onAttach(ctx);
                        // 每次 App 进程启动后，让 daemon 重新应用一次调度
                    } catch (Throwable t) {
                        XposedBridge.log(TAG + ": attach fallback failed: " + t);
                    }
                }
            }, 0L);
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": attach fallback schedule failed: " + t);
        }
    }


    /**
     * UI 卡顿看门狗：每 500ms 往主线程丢一个心跳，若 2s 内没被处理，
     * 就从看门狗线程抓主线程当前调用栈打进日志——下次"卡住"能直接看到卡在哪。
     */
    /** 只测耗时：主线程上超过 50ms 就记一条，用于定位卡顿入口 */
    private static final java.util.concurrent.ExecutorService REQ_POOL =
            java.util.concurrent.Executors.newFixedThreadPool(4, new java.util.concurrent.ThreadFactory() {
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
    private static volatile boolean sSourceRecomputed = false;

    /** 清掉 uc1.b 缓存，让 ua1.v() 重新判断 /data/powercfg.sh */
    /** 只做定位：root 直接确认 /data/powercfg.sh 是否存在（不改 App 行为） */
    private static volatile Boolean sPowercfgExists = null;

    static synchronized void probePowercfg() {
        if (sPowercfgExists != null) {
            return;
        }
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c",
                    "test -f /data/powercfg.sh && echo 1 || echo 0"});
            java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getInputStream()));
            String line = br.readLine();
            br.close();
            p.waitFor();
            try { p.getOutputStream().close(); } catch (Throwable ignored) { }
            try { p.getErrorStream().close(); } catch (Throwable ignored) { }
            sPowercfgExists = Boolean.valueOf("1".equals(line != null ? line.trim() : ""));
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": powercfg probe failed: " + t);
        }
    }

    /** 只修一个时机问题：启动早期 daemon 未就绪时 ua1.v() 会把 false 永久缓存进 uc1.b。
     * 仅在 /data/powercfg.sh 确实存在时补正；不存在时保持原值（正版 f61.d() 因此为 false，自动关开关）。*/
    private static void tryHookPowercfgProbe(ClassLoader cl) {
        try {
            boolean hooked = false;
            for (String[] cand : CAND_SOURCE) {
                try {
                    Class<?> src = XposedHelpers.findClass(cand[0], cl);
                    Method target = null;
                    for (Method m : src.getDeclaredMethods()) {
                        if (cand[1].equals(m.getName()) && m.getReturnType() == boolean.class
                                && m.getParameterTypes().length == 0) {
                            target = m;
                            break;
                        }
                    }
                    if (target == null) {
                        continue;
                    }
                    XposedBridge.hookMethod(target, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            if (sPowercfgExists == null) {
                                probePowercfg();
                            }
                            if (Boolean.TRUE.equals(sPowercfgExists)
                                    && !Boolean.TRUE.equals(param.getResult())) {
                                param.setResult(Boolean.TRUE);
                            }
                        }
                    });
                    hooked = true;
                    break;
                } catch (Throwable inner) {
                }
            }
            if (!hooked) {
                XposedBridge.log(TAG + ": source probe hook: source class not found");
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": source probe hook failed: " + t);
        }
    }

    /** 清掉 uc1.b 后用正版 ua1.v() 重新计算调度来源；失败则保留重试标记，等 daemon 就绪后由成功回调再次触发 */
    public static void recomputeProfileSource() {
        if (sFunnelCls == null) {
            return;
        }
        try {
            ClassLoader cl = sFunnelCls.getClassLoader();
            Class<?> uc1 = findAnyClass(cl, CAND_SOURCE_CACHE);
            if (uc1 == null) {
                sSourceRecomputed = false;
                return;
            }
            Method vm = null;
            for (String[] cand : CAND_SOURCE) {
                try {
                    Class<?> src = XposedHelpers.findClass(cand[0], cl);
                    for (Method m : src.getDeclaredMethods()) {
                        if (cand[1].equals(m.getName()) && m.getReturnType() == boolean.class
                                && m.getParameterTypes().length == 0) {
                            vm = m;
                            break;
                        }
                    }
                    if (vm != null) {
                        break;
                    }
                } catch (Throwable inner) {
                }
            }
            if (vm == null) {
                sSourceRecomputed = false;
                return;
            }
            java.lang.reflect.Field bf = uc1.getDeclaredField("b");
            bf.setAccessible(true);
            bf.set(null, null);
            Object v = vm.invoke(null);
            boolean ok = Boolean.TRUE.equals(v);
            sSourceRecomputed = ok;
        } catch (Throwable t) {
            sSourceRecomputed = false;
            XposedBridge.log(TAG + ": source recompute failed: " + t);
        }
    }


    /** 探针：记录调度页每次取到的"配置来源" */
    /** f61.d() = 调度配置是否可用；为 false 时 App 启动会把 dynamic_control 清零 */
    /** 返回值被 App 忽略的请求：只要发出去即可，不能被我们中断 */
    static boolean isFireAndForget(String action) {
        if (action == null) {
            return false;
        }
        return action.startsWith("scheduler")
                || action.startsWith("notify")
                || action.startsWith("accessibility")
                || action.equals("ksu-late-load")
                || action.equals("adb-monitor-full")
                || action.startsWith("temperature");
    }

    /**
     * 让 daemon 重新应用一次当前调度配置（q40.A → "scheduler-refresh"）。
     * 之前这件事是"daemon 每 2 分钟被杀重启"顺带完成的；
     * 换代之灾修好后 daemon 不再重启，App 启动时就不会再刷新调度，
     * 表现为"每次启动不自动启用调度"。
     */
        /** 只记录：App 直接 exec 的、与 daemon 相关的命令 */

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
                return;
            }
            // kr-script 页面的 visible="run ..." / 脚本取值都走 M("exec-shell", ...)；
            // 这个结果必须真实返回（原版是阻塞等待）。走主线程 300ms 截断会得到 error,
            // 导致 附加功能 里的 MIUI / vivo / OPPO / 联发科 / 高通 专属页全部被判定为不可见。
            if ("exec-shell".equals(action)) {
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
                            r0 = r1;
                        } else {
                        }
                    } catch (Throwable t3) {
                        XposedBridge.log(TAG + ": fast-retry failed " + t3);
                    }
                }
                if (dt0 >= 400L) {
                }
                if (r0 instanceof String && ((String) r0).length() > 0
                        && !"error".equals(r0)) {
                    sLastOk = System.currentTimeMillis();
                    // daemon 一旦能应答，立刻纠正 ua1.v() 的缓存（否则界面先读到 UNKNOWN）
                    if (!sSourceRecomputed) {
                        sSourceRecomputed = true;
                        new Thread(new Runnable() {
                            @Override
                            public void run() {
                                recomputeProfileSource();
                            }
                        }, "SceneUnlock-src").start();
                    }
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
                }
            } catch (Throwable te) {
                // 不取消：像 scheduler-func / scheduler-refresh / notify-* 这类请求，
                // App 根本不看返回值，只要发出去就行；cancel 会把在途请求中断，
                // 导致"界面正常但调度没生效"。让它在后台跑完。
                if (!isFireAndForget(action)) {
                    f.cancel(true);
                }
                // 超时：优先返回该 action 上一次的成功结果（界面不闪、不弹错），
                // 没有缓存才退回 error 交给下一轮
                String cached = LAST_OK.get(action);
                param.setResult(cached != null ? cached : "error");
                closeSocket();
                nudge();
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
            ClassLoader cl = sFunnelCls.getClassLoader();
            for (String uiName : CAND_UI) {
                try {
                    Class<?> ui = cl.loadClass(uiName);
                    Object prefs = ui.getDeclaredMethod("C").invoke(null);
                    Object v = prefs.getClass().getMethod("getString", String.class, String.class)
                            .invoke(prefs, "random_id2", "");
                    if (v instanceof String) {
                        code = (String) v;
                    }
                    break;
                } catch (Throwable ignored) {
                }
            }
            Method g = sFunnelCls.getDeclaredMethod("g", String.class);
            Object r = g.invoke(null, code);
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
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": ping failed: " + t);
        }
    }

    public static long getLastOkMillis() {
        return sLastOk;
    }
    private static final java.util.concurrent.ConcurrentHashMap<String, String> LAST_OK =
            new java.util.concurrent.ConcurrentHashMap<String, String>();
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
                }
                // daemon 未打补丁的信号 → 触发自动重打（60s 冷却）
                DaemonPatcher.onVerdict(s);
            } else if (r == null && param.method instanceof Method
                    && ((Method) param.method).getReturnType() == String.class) {
                param.setResult(SUCCESS_STATE);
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
            Context ctx = null;
            for (Field cand : stateInstance.getClass().getDeclaredFields()) {
                if (java.lang.reflect.Modifier.isStatic(cand.getModifiers())) {
                    continue;
                }
                if (Context.class.isAssignableFrom(cand.getType())
                        || cand.getType().isAssignableFrom(Context.class)) {
                    cand.setAccessible(true);
                    Object v = cand.get(stateInstance);
                    if (v instanceof Context) {
                        ctx = (Context) v;
                        break;
                    }
                }
            }
            if (ctx == null) {
                throw new IllegalStateException("no Context field");
            }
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

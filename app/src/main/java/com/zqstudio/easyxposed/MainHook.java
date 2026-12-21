package com.zqstudio.easyxposed;

import android.annotation.SuppressLint;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.IpPrefix;
import android.net.VpnService;
import android.os.Build;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.WeakHashMap;
import java.lang.reflect.Method;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 改进版 ForceGlobal Hook：
 * 1. 强制全局应用代理（自排除防回环 + 支持界面实时排除指定 App）。
 * 2. 支持屏蔽 IPv6（解决 Google Play 等应用因节点 IPv6 丢包导致的漫长等待超时）。
 * 3. 从 cn_routes.txt 剔除 Google 国内 CDN 网段，强制其走 VPN 防止运营商 QoS 限速。
 * 4. 精确网段抠洞（不因单个 DNS IP 跳过整个 /8 大网段）+ 默认路由兜底。
 */
public class MainHook implements IXposedHookZygoteInit, IXposedHookLoadPackage {

    private static final String TAG = "[ForceGlobal] ";
    private static final String ASSET_ROUTES = "assets/cn_routes.txt";

    // 与配置页面共用同一份常量定义
    private static final String ACTION_CONFIG_CHANGED =
            com.zqstudio.easyxposed.utils.ConfigStore.ACTION_CONFIG_CHANGED;
    private static final String EXTRA_EXCLUDED =
            com.zqstudio.easyxposed.utils.ConfigStore.EXTRA_EXCLUDED;
    private static final String SHADOW_PATH =
            com.zqstudio.easyxposed.utils.ConfigStore.SHADOW_PATH;

    private static final boolean BLOCK_IPV6 = true;

    private static final String[] PRIVATE_ROUTES = {
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "127.0.0.0/8", "169.254.0.0/16",
            "fc00::/7", "fe80::/10"
    };

    private static final String[] FORCE_PROXY_OVERRIDE = {
            "203.208.32.0/19",
            "114.250.64.0/18",
            "180.163.150.0/24",
            "180.163.151.0/24",
            "220.181.174.0/24"
    };

    // ---------------------------------------------------------------- 状态

    // 每个目标进程各自 hook 一次（VpnService.Builder 属于 framework，可被任意进程 hook）
    private static final AtomicBoolean HOOKED = new AtomicBoolean(false);
    private volatile String modulePath;
    private volatile String selfPackage;
    private List<Route> routes;

    /**
     * 进程内排除列表权威缓存。由广播 Intent 携带的数据或影子文件填充，
     * 完全不依赖跨进程 XSharedPreferences（后者在 SELinux category 隔离下读不到）。
     */
    private volatile Set<String> cachedExcluded = Collections.emptySet();
    private volatile long lastExcludedLoadMs = 0L;

    // 配置变更广播监听：勾选/取消勾选后即时重建隧道
    private volatile BroadcastReceiver configReceiver;
    private volatile Context appContext;
    // 当前 VPN 服务实例（用于平滑重建）
    private volatile Object vpnServiceInstance;
    // 缓存加速器最近一次“启动连接”用的 Intent（含 COMMAND + V2RAY_CONFIG），
    // 配置变更后用它重新调用 onStartCommand，走加速器自身完整重连流程。
    private volatile Intent lastConnectIntent;

    private static final class Route {
        final InetAddress addr;
        final int len;

        Route(InetAddress addr, int len) {
            this.addr = addr;
            this.len = len;
        }

        boolean isV6() {
            return addr instanceof Inet6Address;
        }

        boolean contains(InetAddress a) {
            byte[] x = addr.getAddress();
            byte[] y = a.getAddress();
            if (x.length != y.length) return false;
            int full = len / 8;
            int rem = len % 8;
            for (int i = 0; i < full; i++) {
                if (x[i] != y[i]) return false;
            }
            if (rem > 0) {
                int mask = (0xFF << (8 - rem)) & 0xFF;
                return (x[full] & mask) == (y[full] & mask);
            }
            return true;
        }
    }

    private static final class State {
        private final List<InetAddress> protectedIps = new ArrayList<>();
        private boolean hasDefaultV4Route = false;
        private boolean hasAnyV4Route = false;
        private boolean hasDefaultV6Route = false;
        private boolean hasAnyV6Route = false;
        private boolean done = false;

        synchronized void addProtectedIp(InetAddress a) {
            if (a != null && !protectedIps.contains(a)) {
                protectedIps.add(a);
            }
        }

        synchronized List<InetAddress> getProtectedIpsSnapshot() {
            return new ArrayList<>(protectedIps);
        }

        synchronized void recordRoute(InetAddress addr, int prefixLen) {
            if (addr == null) return;
            if (addr instanceof Inet6Address) {
                hasAnyV6Route = true;
                if (prefixLen == 0) hasDefaultV6Route = true;
            } else {
                hasAnyV4Route = true;
                if (prefixLen == 0) hasDefaultV4Route = true;
            }
        }

        synchronized boolean needDefaultV4() {
            return !hasDefaultV4Route;
        }

        synchronized boolean needDefaultV6() {
            return !BLOCK_IPV6 && hasAnyV6Route && !hasDefaultV6Route;
        }

        synchronized boolean markDone() {
            if (done) return false;
            done = true;
            return true;
        }
    }

    private final WeakHashMap<VpnService.Builder, State> states = new WeakHashMap<>();

    private State stateOf(VpnService.Builder b) {
        synchronized (states) {
            State s = states.get(b);
            if (s == null) {
                s = new State();
                states.put(b, s);
            }
            return s;
        }
    }

    // ---------------------------------------------------------------- 配置读取

    /**
     * 读取排除列表：直接返回进程内缓存（由广播或影子文件填充）。
     * 不再使用跨进程 XSharedPreferences —— 它无法读取模块 app 私有目录
     * （app_data_file 带 SELinux category 隔离），实测加速器进程读到空集。
     */
    private Set<String> getExcludedPackages() {
        return cachedExcluded;
    }

    /** 用广播/影子文件传来的最新列表更新进程内缓存。 */
    private void updateExcluded(Set<String> incoming) {
        cachedExcluded = incoming == null
                ? Collections.emptySet()
                : Collections.unmodifiableSet(new HashSet<>(incoming));
        lastExcludedLoadMs = System.currentTimeMillis();
    }

    /**
     * 冷启动时从影子文件读取排除列表（/data/local/tmp 为 shell_data_file，所有 app 可读）。
     * 若读不到则返回空集，等待广播推送。
     */
    private Set<String> readShadowExcluded() {
        File f = new File(SHADOW_PATH);
        if (!f.exists()) return Collections.emptySet();
        Set<String> out = new HashSet<>();
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader(f));
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty()) out.add(line);
            }
            XposedBridge.log(TAG + "从影子文件加载排除列表: " + out.size() + " 个");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "读取影子配置失败: " + t);
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        return out;
    }

    // ---------------------------------------------------------------- 入口

    @Override
    public void initZygote(StartupParam startupParam) {
        modulePath = startupParam.modulePath;
        // 不再在此创建 XSharedPreferences：zygote 里创建的实例会被各进程 fork 复用，
        // 且无法读取模块私有目录（SELinux category 隔离）。配置改由广播 + 影子文件传递。
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        selfPackage = lpparam.packageName;

        // 每个进程各自安装一次框架 hook（VpnService.Builder 属 framework，任意进程可 hook）
        if (!HOOKED.compareAndSet(false, true)) {
            return;
        }

        // 冷启动先用影子文件初始化排除列表，随后广播会推送最新值覆盖
        updateExcluded(readShadowExcluded());

        captureVpnService(lpparam);
        registerConfigReceiver(lpparam);

        hookAllowedApplication();
        hookDisallowedApplication();
        hookLocalAddressesAndDns();
        hookRoute();
        hookEstablish();
    }

    // ---------------------------------------------------------------- hooks

    private void hookAllowedApplication() {
        try {
            XposedHelpers.findAndHookMethod(VpnService.Builder.class, "addAllowedApplication",
                    String.class, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            param.setResult(param.thisObject);
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Hook addAllowedApplication 失败: " + t);
        }
    }

    /** 保留对 VPN 自身及用户在界面中勾选排除 App 的放行，其余拦截 */
    private void hookDisallowedApplication() {
        try {
            XposedHelpers.findAndHookMethod(VpnService.Builder.class, "addDisallowedApplication",
                    String.class, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            String pkg = (String) param.args[0];
                            if (pkg == null) return;
                            if (pkg.equals(selfPackage)) return;
                            if (getExcludedPackages().contains(pkg)) return;
                            param.setResult(param.thisObject);
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Hook addDisallowedApplication 失败: " + t);
        }
    }

    private void hookLocalAddressesAndDns() {
        XC_MethodHook hook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args == null || param.args.length == 0) return;
                InetAddress a = toAddress(param.args[0]);
                if (a == null) return;

                if (BLOCK_IPV6 && a instanceof Inet6Address) {
                    param.setResult(param.thisObject);
                    return;
                }
                stateOf((VpnService.Builder) param.thisObject).addProtectedIp(a);
            }
        };
        try {
            XposedBridge.hookAllMethods(VpnService.Builder.class, "addAddress", hook);
            XposedBridge.hookAllMethods(VpnService.Builder.class, "addDnsServer", hook);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Hook addAddress/addDnsServer 失败: " + t);
        }
    }

    private void hookRoute() {
        XC_MethodHook routeHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (param.args == null || param.args.length == 0) return;
                InetAddress addr = null;
                int prefixLen = -1;

                if (Build.VERSION.SDK_INT >= 21 && param.args[0] instanceof IpPrefix) {
                    IpPrefix p = (IpPrefix) param.args[0];
                    addr = p.getAddress();
                    prefixLen = p.getPrefixLength();
                } else if (param.args.length >= 2 && param.args[1] instanceof Integer) {
                    addr = toAddress(param.args[0]);
                    prefixLen = (Integer) param.args[1];
                }

                if (addr == null || prefixLen < 0) return;

                if (BLOCK_IPV6 && addr instanceof Inet6Address) {
                    param.setResult(param.thisObject);
                    return;
                }

                State st = stateOf((VpnService.Builder) param.thisObject);
                st.recordRoute(addr, prefixLen);
                if (prefixLen == addr.getAddress().length * 8) {
                    st.addProtectedIp(addr);
                }
            }
        };
        try {
            XposedBridge.hookAllMethods(VpnService.Builder.class, "addRoute", routeHook);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Hook addRoute 失败: " + t);
        }
    }

    private void hookEstablish() {
        try {
            XposedHelpers.findAndHookMethod(VpnService.Builder.class, "establish",
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            VpnService.Builder builder = (VpnService.Builder) param.thisObject;
                            State st = stateOf(builder);
                            if (!st.markDone()) return;

                            // 1. 自排除防回环
                            String me = selfPackage;
                            if (me != null) {
                                try {
                                    builder.addDisallowedApplication(me);
                                } catch (Throwable t) {
                                    XposedBridge.log(TAG + "自排除失败: " + t);
                                }
                            }

                            // 2. 应用用户在界面勾选的排除列表（每次建连前重载最新配置）
                            Set<String> excluded = getExcludedPackages();
                            int excludedOk = 0;
                            for (String pkg : excluded) {
                                if (pkg == null || pkg.isEmpty() || pkg.equals(me)) continue;
                                try {
                                    builder.addDisallowedApplication(pkg);
                                    excludedOk++;
                                } catch (Throwable t) {
                                    XposedBridge.log(TAG + "排除应用失败 " + pkg + ": " + t);
                                }
                            }
                            if (excludedOk > 0) {
                                XposedBridge.log(TAG + "已排除 " + excludedOk + " 个应用不走代理");
                            }

                            // 3. 确保全量默认路由存在
                            try {
                                if (st.needDefaultV4()) {
                                    builder.addRoute("0.0.0.0", 0);
                                    XposedBridge.log(TAG + "已自动补全 IPv4 默认路由 0.0.0.0/0");
                                }
                                if (st.needDefaultV6()) {
                                    builder.addRoute("::", 0);
                                    XposedBridge.log(TAG + "已自动补全 IPv6 默认路由 ::/0");
                                }
                            } catch (Throwable t) {
                                XposedBridge.log(TAG + "补全默认路由失败: " + t);
                            }

                            // 4. 排除直连网段
                            excludeRoutes(builder, st);
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log(TAG + "Hook establish 失败: " + t);
        }
    }

    // ---------------------------------------------------------------- 实时生效

    /**
     * 捕获当前进程里的 VpnService 实例。
     * VpnService 由加速器在独立进程/主线程创建，hook 其 onCreate 保存实例，
     * 广播到来时借助它平滑重建隧道。
     */
    private void captureVpnService(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            // VpnService 自身未声明 onCreate（继承自 Service），直接 hook VpnService.class
            // 会抛 NoSuchMethodError。改为 hook Service.onCreate 并过滤出 VpnService 子类。
            XposedHelpers.findAndHookMethod(android.app.Service.class, "onCreate",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object o = param.thisObject;
                            if (o instanceof VpnService) {
                                vpnServiceInstance = o;
                                XposedBridge.log(TAG + "已捕获 VpnService 实例: "
                                        + o.getClass().getName());
                                // 动态 hook 该类自身的 onStartCommand：
                                // 加速器覆写了 onStartCommand，hook 父类 Service 无效。
                                hookStartCommandOf(o.getClass());
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log(TAG + "捕获 VpnService 实例失败: " + t);
        }
    }

    /** 已 hook 过 onStartCommand 的类，避免重复 hook */
    private volatile Class<?> hookedStartClass;

    /**
     * hook 加速器 VpnService 子类自身的 onStartCommand，缓存“启动连接”Intent。
     * 该类（v2rayNG 架构）从 Intent 读取 COMMAND(枚举) 与 V2RAY_CONFIG，
     * START 命令会 onDestroy 旧隧道再 startCore 建新隧道。保存这个 Intent，
     * 配置变更后原样重放即可触发加速器自己的完整重连。
     */
    private void hookStartCommandOf(Class<?> cls) {
        if (cls == null || cls == hookedStartClass) return;
        hookedStartClass = cls;
        try {
            XposedBridge.hookAllMethods(cls, "onStartCommand", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Intent intent = (Intent) param.args[0];
                    if (intent == null) return;
                    StringBuilder keys = new StringBuilder();
                    try {
                        android.os.Bundle ex = intent.getExtras();
                        if (ex != null) {
                            for (String k : ex.keySet()) keys.append(k).append(' ');
                        }
                    } catch (Throwable ignored) {
                    }
                    XposedBridge.log(TAG + "onStartCommand extra keys: " + keys
                            + " action=" + intent.getAction());
                    if (intent.hasExtra("V2RAY_CONFIG")) {
                        lastConnectIntent = intent;
                        XposedBridge.log(TAG + "已缓存加速器连接 Intent（含 V2RAY_CONFIG）");
                    }
                }
            });
            XposedBridge.log(TAG + "已 hook " + cls.getName() + ".onStartCommand");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hook onStartCommand 失败: " + t);
        }
    }

    /**
     * 注册配置变更广播接收器：配置页面勾选/取消勾选后发送广播，
     * 这里立即强制刷新排除列表并重建 VPN 隧道，使“勾选即生效”。
     */
    private void registerConfigReceiver(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            XposedHelpers.findAndHookMethod(android.app.Application.class, "onCreate",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            final Context ctx = (Context) param.thisObject;
                            appContext = ctx;
                            if (configReceiver != null) return;
                            try {
                                configReceiver = new BroadcastReceiver() {
                                    @Override
                                    public void onReceive(Context c, Intent intent) {
                                        // 主通道：从广播 Intent 直接读取排除列表（最可靠）
                                        Set<String> latest = null;
                                        if (intent != null && intent.hasExtra(EXTRA_EXCLUDED)) {
                                            String[] arr = intent.getStringArrayExtra(EXTRA_EXCLUDED);
                                            if (arr != null) {
                                                latest = new HashSet<>(Arrays.asList(arr));
                                            }
                                        }
                                        if (latest == null) {
                                            // 兜底：读影子文件
                                            latest = readShadowExcluded();
                                        }
                                        updateExcluded(latest);
                                        XposedBridge.log(TAG + "收到配置变更，当前排除 "
                                                + latest.size() + " 个应用: " + latest);
                                        // 触发加速器自身重连以立即应用；仅极短闪断，
                                        // 未连接时不重放（rebuildTunnel 内部判断）。
                                        rebuildTunnel(c);
                                    }
                                };
                                IntentFilter filter = new IntentFilter(ACTION_CONFIG_CHANGED);
                                if (Build.VERSION.SDK_INT >= 33) {
                                    ctx.registerReceiver(configReceiver, filter, Context.RECEIVER_EXPORTED);
                                } else {
                                    ctx.registerReceiver(configReceiver, filter);
                                }
                                XposedBridge.log(TAG + "配置变更广播已注册");
                            } catch (Throwable t) {
                                XposedBridge.log(TAG + "注册配置广播失败: " + t);
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log(TAG + "安装配置广播 Hook 失败: " + t);
        }
    }

    /**
     * 触发加速器自身“重新连接”以应用最新排除列表。
     *
     * 为什么不用 onRevoke：那是 VpnService 被系统撤销的回调，直接调用只会关闭
     * 隧道而加速器不会自动重连，导致长时间断网。
     *
     * 正确做法：重放加速器启动连接时用的那个 Intent（含 COMMAND + V2RAY_CONFIG），
     * 调用其 onStartCommand。加速器会走自己的完整流程：onDestroy 旧隧道 →
     * startCore → 新建隧道 → establish()，此时 hook 会用最新排除列表配置
     * addDisallowedApplication。表现为极短暂闪断（与用户手动断开重连一致），
     * 之后立即生效。
     */
    private void rebuildTunnel(Context ctx) {
        if (vpnServiceInstance == null || lastConnectIntent == null) {
            XposedBridge.log(TAG + "无连接 Intent 缓存（加速器未连接），配置将在下次建立 VPN 连接时生效");
            return;
        }
        try {
            Method m = vpnServiceInstance.getClass().getMethod(
                    "onStartCommand", Intent.class, int.class, int.class);
            m.setAccessible(true);
            // 复用同一个 Intent：其中 COMMAND=START、V2RAY_CONFIG=当前配置
            m.invoke(vpnServiceInstance, lastConnectIntent, 0, 0);
            XposedBridge.log(TAG + "已重放加速器连接 Intent 触发重连，最新排除列表将生效");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "重放连接 Intent 失败: " + t);
        }
    }

    // ---------------------------------------------------------------- 路由与抠洞（保持不变）

    @SuppressLint("NewApi")
    private void excludeRoutes(VpnService.Builder builder, State st) {
        if (Build.VERSION.SDK_INT < 33) {
            XposedBridge.log(TAG + "系统低于 Android 13，跳过 excludeRoute");
            return;
        }

        List<Route> list = routes();
        if (list.isEmpty()) {
            XposedBridge.log(TAG + "没有可用的排除路由表，全部走 VPN");
            return;
        }

        long startMs = System.currentTimeMillis();
        List<InetAddress> protectedIps = st.getProtectedIpsSnapshot();
        int ok = 0, splitCount = 0, failed = 0;

        for (Route r : list) {
            if (BLOCK_IPV6 && r.isV6()) continue;

            List<Route> safeSegments = subtractProtected(r, protectedIps);
            if (safeSegments.size() > 1 || safeSegments.isEmpty()) {
                splitCount++;
            }

            for (Route seg : safeSegments) {
                try {
                    builder.excludeRoute(new IpPrefix(seg.addr, seg.len));
                    ok++;
                } catch (Throwable e) {
                    if (failed++ == 0) {
                        XposedBridge.log(TAG + "排除路由失败(仅记录首个): "
                                + seg.addr.getHostAddress() + "/" + seg.len + " -> " + e);
                    }
                }
            }
        }

        long cost = System.currentTimeMillis() - startMs;
        XposedBridge.log(TAG + "排除路由完成，下发: " + ok + " 条，触发抠洞拆分: " + splitCount
                + " 处，失败: " + failed + "，耗时: " + cost + "ms");
    }

    private static List<Route> subtractProtected(Route r, List<InetAddress> locals) {
        List<Route> current = Collections.singletonList(r);
        for (InetAddress target : locals) {
            List<Route> next = new ArrayList<>();
            for (Route seg : current) {
                if (!seg.contains(target)) {
                    next.add(seg);
                } else {
                    splitAndExclude(seg, target, next);
                }
            }
            current = next;
            if (current.isEmpty()) break;
        }
        return current;
    }

    private static void splitAndExclude(Route seg, InetAddress target, List<Route> out) {
        int maxBits = seg.addr.getAddress().length * 8;
        if (seg.len >= maxBits) return;

        byte[] base = seg.addr.getAddress();
        byte[] tgt = target.getAddress();
        int bitIndex = seg.len;
        int byteIdx = bitIndex / 8;
        int bitMask = 1 << (7 - (bitIndex % 8));

        byte[] leftBytes = base.clone();
        leftBytes[byteIdx] &= ~bitMask;
        byte[] rightBytes = base.clone();
        rightBytes[byteIdx] |= bitMask;

        boolean targetInRight = (tgt[byteIdx] & bitMask) != 0;
        try {
            Route left = new Route(InetAddress.getByAddress(leftBytes), seg.len + 1);
            Route right = new Route(InetAddress.getByAddress(rightBytes), seg.len + 1);
            if (targetInRight) {
                out.add(left);
                splitAndExclude(right, target, out);
            } else {
                out.add(right);
                splitAndExclude(left, target, out);
            }
        } catch (Throwable ignored) {
        }
    }

    private synchronized List<Route> routes() {
        if (routes != null) return routes;

        List<String> lines = new ArrayList<>(Arrays.asList(PRIVATE_ROUTES));
        List<String> fromAsset = readAssetLines();
        boolean hasAsset = fromAsset != null && !fromAsset.isEmpty();
        if (hasAsset) {
            lines.addAll(fromAsset);
        } else {
            XposedBridge.log(TAG + "未找到或读不到 " + ASSET_ROUTES + "，仅排除局域网地址，其余全部走 VPN");
        }

        List<Route> parsed = new ArrayList<>(lines.size());
        for (String s : lines) {
            Route r = parse(s);
            if (r != null) parsed.add(r);
        }

        List<Route> merged = merge(parsed);
        List<Route> finalRoutes = applyForceProxyOverrides(merged);

        if (hasAsset) {
            XposedBridge.log(TAG + "从 " + ASSET_ROUTES + " 加载 " + fromAsset.size()
                    + " 条，合并并扣除强制代理段后共 " + finalRoutes.size() + " 条");
        }
        routes = finalRoutes;
        return routes;
    }

    private static List<Route> applyForceProxyOverrides(List<Route> baseRoutes) {
        List<Route> overrides = new ArrayList<>();
        for (String cidr : FORCE_PROXY_OVERRIDE) {
            Route r = parse(cidr);
            if (r != null) overrides.add(r);
        }
        if (overrides.isEmpty()) return baseRoutes;

        List<Route> v4Base = new ArrayList<>();
        List<Route> v6Base = new ArrayList<>();
        for (Route r : baseRoutes) {
            if (r.isV6()) v6Base.add(r);
            else v4Base.add(r);
        }

        List<Route> v4Over = new ArrayList<>();
        List<Route> v6Over = new ArrayList<>();
        for (Route r : overrides) {
            if (r.isV6()) v6Over.add(r);
            else v4Over.add(r);
        }

        List<Route> out = new ArrayList<>();
        out.addAll(subtractRouteLists(v4Base, v4Over, 4));
        out.addAll(subtractRouteLists(v6Base, v6Over, 16));
        return out;
    }

    private static List<Route> subtractRouteLists(List<Route> base, List<Route> sub, int bytes) {
        if (base.isEmpty()) return Collections.emptyList();
        if (sub.isEmpty()) return base;

        final int bits = bytes * 8;
        List<BigInteger[]> cur = toMergedRanges(base, bits);
        List<BigInteger[]> cuts = toMergedRanges(sub, bits);

        for (BigInteger[] cut : cuts) {
            List<BigInteger[]> next = new ArrayList<>();
            for (BigInteger[] seg : cur) {
                if (cut[1].compareTo(seg[0]) < 0 || cut[0].compareTo(seg[1]) > 0) {
                    next.add(seg);
                    continue;
                }
                if (cut[0].compareTo(seg[0]) > 0) {
                    next.add(new BigInteger[]{seg[0], cut[0].subtract(BigInteger.ONE)});
                }
                if (cut[1].compareTo(seg[1]) < 0) {
                    next.add(new BigInteger[]{cut[1].add(BigInteger.ONE), seg[1]});
                }
            }
            cur = next;
        }
        return rangesToRoutes(cur, bytes);
    }

    private List<String> readAssetLines() {
        String path = modulePath;
        if (path == null) return null;
        try (ZipFile zf = new ZipFile(path)) {
            ZipEntry e = zf.getEntry(ASSET_ROUTES);
            if (e == null) return null;
            List<String> out = new ArrayList<>();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(zf.getInputStream(e), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    line = line.trim();
                    if (!line.isEmpty() && !line.startsWith("#")) out.add(line);
                }
            }
            return out;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "读取 " + ASSET_ROUTES + " 失败: " + t);
            return null;
        }
    }

    private static Route parse(String cidr) {
        try {
            int slash = cidr.indexOf('/');
            if (slash <= 0) return null;
            InetAddress a = toAddress(cidr.substring(0, slash));
            if (a == null) return null;
            int len = Integer.parseInt(cidr.substring(slash + 1).trim());
            if (len < 0 || len > a.getAddress().length * 8) return null;
            return new Route(a, len);
        } catch (Throwable t) {
            return null;
        }
    }

    private static InetAddress toAddress(Object o) {
        try {
            if (o instanceof InetAddress) return (InetAddress) o;
            if (o instanceof String && ((String) o).matches("[0-9a-fA-F:.]+")) {
                return InetAddress.getByName((String) o);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static List<Route> merge(List<Route> in) {
        List<Route> v4 = new ArrayList<>();
        List<Route> v6 = new ArrayList<>();
        for (Route r : in) {
            if (r.isV6()) v6.add(r);
            else v4.add(r);
        }
        List<Route> out = new ArrayList<>();
        out.addAll(rangesToRoutes(toMergedRanges(v4, 32), 4));
        out.addAll(rangesToRoutes(toMergedRanges(v6, 128), 16));
        return out;
    }

    private static List<BigInteger[]> toMergedRanges(List<Route> list, int bits) {
        if (list.isEmpty()) return Collections.emptyList();
        List<BigInteger[]> ranges = new ArrayList<>(list.size());
        for (Route r : list) {
            int host = bits - r.len;
            BigInteger start = new BigInteger(1, r.addr.getAddress()).shiftRight(host).shiftLeft(host);
            BigInteger end = start.add(BigInteger.ONE.shiftLeft(host)).subtract(BigInteger.ONE);
            ranges.add(new BigInteger[]{start, end});
        }
        Collections.sort(ranges, new Comparator<BigInteger[]>() {
            @Override
            public int compare(BigInteger[] a, BigInteger[] b) {
                return a[0].compareTo(b[0]);
            }
        });

        List<BigInteger[]> merged = new ArrayList<>();
        BigInteger[] cur = ranges.get(0);
        for (int i = 1; i < ranges.size(); i++) {
            BigInteger[] nx = ranges.get(i);
            if (nx[0].compareTo(cur[1].add(BigInteger.ONE)) <= 0) {
                if (nx[1].compareTo(cur[1]) > 0) cur = new BigInteger[]{cur[0], nx[1]};
            } else {
                merged.add(cur);
                cur = nx;
            }
        }
        merged.add(cur);
        return merged;
    }

    private static List<Route> rangesToRoutes(List<BigInteger[]> merged, int bytes) {
        List<Route> out = new ArrayList<>();
        final int bits = bytes * 8;
        for (BigInteger[] rg : merged) {
            BigInteger start = rg[0];
            BigInteger end = rg[1];
            while (start.compareTo(end) <= 0) {
                int align = start.signum() == 0 ? bits : start.getLowestSetBit();
                int fit = end.subtract(start).add(BigInteger.ONE).bitLength() - 1;
                int k = Math.min(align, fit);
                try {
                    out.add(new Route(InetAddress.getByAddress(toBytes(start, bytes)), bits - k));
                } catch (Throwable ignored) {
                }
                start = start.add(BigInteger.ONE.shiftLeft(k));
            }
        }
        return out;
    }

    private static byte[] toBytes(BigInteger v, int bytes) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[bytes];
        int copy = Math.min(raw.length, bytes);
        System.arraycopy(raw, raw.length - copy, out, bytes - copy, copy);
        return out;
    }
}

package com.zqstudio.easyxposed;

import android.annotation.SuppressLint;
import android.content.Context;
import android.database.Cursor;
import android.net.IpPrefix;
import android.net.Uri;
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
 * 1. 强制全局应用代理（自排除防回环 + 支持界面持久排除指定 App，建隧道时生效）。
 * 2. 支持界面配置的 IP/CIDR 规则：proxy 强制走代理、direct 强制直连，建隧道时读取最新规则。
 * 3. 支持屏蔽 IPv6（解决 Google Play 等应用因节点 IPv6 丢包导致的漫长等待超时）。
 * 4. 从 cn_routes.txt 剔除 Google 国内 CDN 网段，强制其走 VPN 防止运营商 QoS 限速。
 * 5. 精确网段抠洞（不因单个 DNS IP 跳过整个 /8 大网段）+ 默认路由兜底。
 */
public class MainHook implements IXposedHookZygoteInit, IXposedHookLoadPackage {

    private static final String TAG = "[ForceGlobal] ";
    private static final String ASSET_ROUTES = "assets/cn_routes.txt";

    // 与配置页面共用同一份常量定义
    private static final Uri CONFIG_URI =
            Uri.parse(com.zqstudio.easyxposed.utils.ConfigStore.CONTENT_URI);
    private static final String COLUMN_PACKAGE =
            com.zqstudio.easyxposed.utils.ConfigStore.COLUMN_PACKAGE;
    private static final String SHADOW_PATH =
            com.zqstudio.easyxposed.utils.ConfigStore.SHADOW_PATH;

    // IP/CIDR 规则（proxy = 强制走代理；direct = 强制直连）
    private static final Uri RULES_URI =
            Uri.parse(com.zqstudio.easyxposed.utils.ConfigStore.CONTENT_URI_RULES);
    private static final String COLUMN_RULE =
            com.zqstudio.easyxposed.utils.ConfigStore.COLUMN_RULE;
    private static final String SHADOW_RULES_PATH =
            com.zqstudio.easyxposed.utils.ConfigStore.SHADOW_RULES_PATH;
    private static final String RULE_PROXY =
            com.zqstudio.easyxposed.utils.ConfigStore.RULE_PROXY;
    private static final String RULE_DIRECT =
            com.zqstudio.easyxposed.utils.ConfigStore.RULE_DIRECT;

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

    /**
     * 进程内排除列表缓存。每次建立 VPN 隧道前从模块 ContentProvider 读取最新持久化配置，
     * 不使用跨进程 XSharedPreferences（SELinux category 隔离下读不到模块私有目录），
     * 也不依赖广播/重连，因此配置页勾选不会打断当前代理。
     */
    private volatile Set<String> cachedExcluded = Collections.emptySet();
    private volatile Context appContext;

    /**
     * 进程内 IP/CIDR 规则缓存，元素为 "action|cidr"。
     * 每次 establish() 前从模块 ContentProvider 重新读取，保证规则变更在下次建隧道时生效。
     */
    private volatile Set<String> cachedRules = Collections.emptySet();

    /** 内置直连网段（私网/本地）解析后的缓存，不含用户规则。 */
    private List<Route> baseRoutesCache;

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

    /** 返回当前进程内排除列表缓存。建隧道前会先调用 refreshExcludedFromProvider()。 */
    private Set<String> getExcludedPackages() {
        return cachedExcluded;
    }

    private void updateExcluded(Set<String> incoming) {
        cachedExcluded = incoming == null
                ? Collections.<String>emptySet()
                : Collections.unmodifiableSet(new HashSet<String>(incoming));
    }

    /**
     * 从模块导出的 ContentProvider 读取最新持久化配置。
     * 这是“一直生效”的核心：进程重启、加速器重连、开机后只要重新 establish()，
     * 就会重新查询这里，拿到配置页保存的排除列表。
     */
    private void refreshExcludedFromProvider() {
        Set<String> fromProvider = queryExcludedFromProvider();
        if (fromProvider != null) {
            updateExcluded(fromProvider);
            XposedBridge.log(TAG + "从配置 Provider 加载排除列表: " + fromProvider.size() + " 个");
            return;
        }
        // Provider 暂不可用时，保留已有缓存；只有缓存为空才退回影子文件，
        // 避免模块进程尚未启动时把已有配置误清空。
        if (cachedExcluded.isEmpty()) {
            updateExcluded(readShadowExcluded());
        }
    }

    private Set<String> queryExcludedFromProvider() {
        Context ctx = appContext;
        if (ctx == null) return null;
        Cursor cursor = null;
        try {
            cursor = ctx.getContentResolver().query(
                    CONFIG_URI, new String[]{COLUMN_PACKAGE}, null, null, null);
            if (cursor == null) return null;
            Set<String> result = new HashSet<String>();
            while (cursor.moveToNext()) {
                String pkg = cursor.getString(0);
                if (pkg != null && !pkg.isEmpty()) result.add(pkg);
            }
            return result;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "读取配置 Provider 失败: " + t);
            return null;
        } finally {
            if (cursor != null) {
                try { cursor.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Provider 不可用时的兜底：从影子文件读取排除列表。 */
    private Set<String> readShadowExcluded() {
        File f = new File(SHADOW_PATH);
        if (!f.exists()) return Collections.<String>emptySet();
        Set<String> out = new HashSet<String>();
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

    // ---------------------------------------------------------------- IP/CIDR 规则读取

    /**
     * 从模块 ContentProvider 读取最新 IP/CIDR 规则（"action|cidr"）。
     * 与排除列表一致：每次 establish() 前重读，规则变更在下一次建隧道时生效。
     */
    private void refreshRulesFromProvider() {
        Set<String> fromProvider = queryRulesFromProvider();
        if (fromProvider != null) {
            updateRules(fromProvider);
            XposedBridge.log(TAG + "从配置 Provider 加载 IP 规则: " + fromProvider.size() + " 条");
            return;
        }
        if (cachedRules.isEmpty()) {
            updateRules(readShadowRules());
        }
    }

    private void updateRules(Set<String> incoming) {
        cachedRules = incoming == null
                ? Collections.<String>emptySet()
                : Collections.unmodifiableSet(new HashSet<String>(incoming));
    }

    private Set<String> queryRulesFromProvider() {
        Context ctx = appContext;
        if (ctx == null) return null;
        Cursor cursor = null;
        try {
            cursor = ctx.getContentResolver().query(
                    RULES_URI, new String[]{COLUMN_RULE}, null, null, null);
            if (cursor == null) return null;
            Set<String> result = new HashSet<String>();
            while (cursor.moveToNext()) {
                String rule = cursor.getString(0);
                if (rule != null && !rule.trim().isEmpty()) result.add(rule.trim());
            }
            return result;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "读取规则 Provider 失败: " + t);
            return null;
        } finally {
            if (cursor != null) {
                try { cursor.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Provider 不可用时的兜底：从影子文件读取 IP 规则。 */
    private Set<String> readShadowRules() {
        File f = new File(SHADOW_RULES_PATH);
        if (!f.exists()) return Collections.<String>emptySet();
        Set<String> out = new HashSet<String>();
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader(f));
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty()) out.add(line);
            }
            XposedBridge.log(TAG + "从影子文件加载 IP 规则: " + out.size() + " 条");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "读取影子规则失败: " + t);
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        return out;
    }

    /** 解析 "action|cidr"；格式非法返回 null。 */
    private static String[] splitRule(String rule) {
        if (rule == null) return null;
        String trimmed = rule.trim();
        int sep = trimmed.indexOf('|');
        if (sep <= 0 || sep == trimmed.length() - 1) return null;
        String action = trimmed.substring(0, sep);
        String cidr = trimmed.substring(sep + 1);
        if (!RULE_PROXY.equals(action) && !RULE_DIRECT.equals(action)) return null;
        return new String[]{action, cidr};
    }

    // ---------------------------------------------------------------- 入口

    @Override
    public void initZygote(StartupParam startupParam) {
        modulePath = startupParam.modulePath;
        // 不在此创建 XSharedPreferences：zygote 里创建的实例会被各进程 fork 复用，
        // 且无法读取模块私有目录（SELinux category 隔离）。配置改由 ContentProvider 读取。
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        selfPackage = lpparam.packageName;

        // 每个进程各自安装一次框架 hook（VpnService.Builder 属 framework，任意进程可 hook）
        if (!HOOKED.compareAndSet(false, true)) {
            return;
        }

        captureApplicationContext(lpparam);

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

                            // 2. 应用用户在界面勾选的排除列表（每次建连前从 Provider 重载最新配置）
                            refreshExcludedFromProvider();
                            // 2.1 读取最新 IP/CIDR 规则（proxy 强制代理 / direct 强制直连）
                            refreshRulesFromProvider();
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

    // ---------------------------------------------------------------- 配置上下文

    /**
     * 捕获当前进程的 Application Context，用于查询模块 ConfigProvider。
     * 只保存 Context，不注册广播、不重放连接 Intent：配置变更不打断当前代理，
     * 只在下一次建立 VPN 隧道时通过 Provider 读取最新持久化列表。
     */
    private void captureApplicationContext(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            XposedHelpers.findAndHookMethod(android.app.Application.class, "onCreate",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            appContext = (Context) param.thisObject;
                            refreshExcludedFromProvider();
                            refreshRulesFromProvider();
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log(TAG + "捕获 Application Context 失败: " + t);
        }
    }

    // ---------------------------------------------------------------- 路由与抠洞（保持不变）

    @SuppressLint("NewApi")
    private void excludeRoutes(VpnService.Builder builder, State st) {
        if (Build.VERSION.SDK_INT < 33) {
            XposedBridge.log(TAG + "系统低于 Android 13，不支持 excludeRoute："
                    + "direct 规则无法生效，proxy 规则仍按默认全量路由走代理");
            return;
        }

        List<Route> list = buildExcludeRoutes();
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

    private synchronized List<Route> baseRoutes() {
        if (baseRoutesCache != null) return baseRoutesCache;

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
        if (hasAsset) {
            XposedBridge.log(TAG + "从 " + ASSET_ROUTES + " 加载 " + fromAsset.size()
                    + " 条，合并后共 " + merged.size() + " 条");
        }
        baseRoutesCache = merged;
        return baseRoutesCache;
    }

    /**
     * 计算本次建隧道要下发的排除路由表（= 直连网段）。
     *
     * 组成：
     * 1. 内置私网/本地段 + cn_routes.txt 国内网段（baseRoutes）；
     * 2. 用户 direct 规则：加入排除表，强制直连；
     * 3. 内置 FORCE_PROXY_OVERRIDE + 用户 proxy 规则：从排除表中扣除，强制走代理。
     *
     * 用户 proxy 规则优先级高于 direct 规则（同一 CIDR 在规则页只保留一条）。
     */
    private List<Route> buildExcludeRoutes() {
        List<Route> base = new ArrayList<>(baseRoutes());

        List<Route> proxyOverrides = new ArrayList<>();
        for (String cidr : FORCE_PROXY_OVERRIDE) {
            Route r = parse(cidr);
            if (r != null) proxyOverrides.add(r);
        }

        int directCount = 0;
        int proxyCount = 0;
        int invalidCount = 0;
        for (String rule : cachedRules) {
            String[] parts = splitRule(rule);
            if (parts == null) {
                invalidCount++;
                continue;
            }
            Route r = parse(parts[1]);
            if (r == null) {
                invalidCount++;
                continue;
            }
            if (RULE_PROXY.equals(parts[0])) {
                proxyOverrides.add(r);
                proxyCount++;
            } else if (RULE_DIRECT.equals(parts[0])) {
                base.add(r);
                directCount++;
            } else {
                invalidCount++;
            }
        }

        List<Route> merged = merge(base);
        List<Route> out = applyForceProxyOverrides(merged, proxyOverrides);

        XposedBridge.log(TAG + "应用 IP 规则: 强制直连 " + directCount + " 条，强制代理 " + proxyCount
                + " 条，忽略 " + invalidCount + " 条；排除路由共 " + out.size() + " 条");
        return out;
    }

    private static List<Route> applyForceProxyOverrides(List<Route> baseRoutes, List<Route> overrides) {
        if (overrides == null || overrides.isEmpty()) return baseRoutes;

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

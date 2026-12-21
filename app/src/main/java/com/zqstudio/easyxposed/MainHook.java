package com.zqstudio.easyxposed;

import android.annotation.SuppressLint;
import android.net.IpPrefix;
import android.net.VpnService;
import android.os.Build;

import java.io.BufferedReader;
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
import de.robv.android.xposed.XSharedPreferences;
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

    // 与 MainActivity 保持一致
    private static final String MODULE_PACKAGE = "com.zqstudio.easyxposed";
    private static final String PREF_NAME = "proxy_exclude_config";
    private static final String KEY_EXCLUDED = "excluded_packages";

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

    private static final AtomicBoolean HOOKED = new AtomicBoolean(false);
    private volatile String modulePath;
    private volatile String selfPackage;
    private List<Route> routes;
    private volatile XSharedPreferences prefs;
    private volatile long lastPrefReloadMs = 0L;
    private volatile Set<String> cachedExcluded = Collections.emptySet();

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

    private Set<String> getExcludedPackages() {
        long now = System.currentTimeMillis();
        if (now - lastPrefReloadMs < 1500L) {
            return cachedExcluded;
        }
        synchronized (this) {
            if (now - lastPrefReloadMs < 1500L) {
                return cachedExcluded;
            }
            try {
                if (prefs == null) {
                    prefs = new XSharedPreferences(MODULE_PACKAGE, PREF_NAME);
                }
                prefs.makeWorldReadable();
                prefs.reload();
                Set<String> raw = prefs.getStringSet(KEY_EXCLUDED, null);
                cachedExcluded = raw == null
                        ? Collections.emptySet()
                        : Collections.unmodifiableSet(new HashSet<>(raw));
            } catch (Throwable t) {
                XposedBridge.log(TAG + "读取排除列表失败: " + t);
            }
            lastPrefReloadMs = now;
            return cachedExcluded;
        }
    }

    // ---------------------------------------------------------------- 入口

    @Override
    public void initZygote(StartupParam startupParam) {
        modulePath = startupParam.modulePath;
        try {
            prefs = new XSharedPreferences(MODULE_PACKAGE, PREF_NAME);
            prefs.makeWorldReadable();
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        selfPackage = lpparam.packageName;
        if (!HOOKED.compareAndSet(false, true)) return;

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

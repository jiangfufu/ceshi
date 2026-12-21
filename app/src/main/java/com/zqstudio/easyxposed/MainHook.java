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
import java.lang.reflect.Constructor;
import java.math.BigInteger;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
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

    // 在线规则组订阅（已启用的订阅元数据 + 内容文件）
    private static final Uri SUBS_URI =
            Uri.parse(com.zqstudio.easyxposed.utils.ConfigStore.CONTENT_URI_SUBS);
    private static final String COLUMN_SUB_ID =
            com.zqstudio.easyxposed.utils.ConfigStore.COLUMN_SUB_ID;
    private static final String COLUMN_SUB_ACTION =
            com.zqstudio.easyxposed.utils.ConfigStore.COLUMN_SUB_ACTION;
    private static final String COLUMN_SUB_MTIME =
            com.zqstudio.easyxposed.utils.ConfigStore.COLUMN_SUB_MTIME;
    private static final String SUB_FILE_PREFIX =
            com.zqstudio.easyxposed.utils.ConfigStore.CONTENT_URI_SUB_FILE_PREFIX;
    private static final String SHADOW_SUBS_PATH =
            com.zqstudio.easyxposed.utils.ConfigStore.SHADOW_SUBS_PATH;

    private static final boolean BLOCK_IPV6 = true;

    /**
     * 单次 establish() 允许下发的排除路由上限。
     * 超限时只下发前 N 条并打日志：未排除的网段仍然走代理（与默认行为一致，安全方向）。
     */
    private static final int MAX_EXCLUDE_ROUTES = 60000;

    private static final String[] PRIVATE_ROUTES = {
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            // 127.0.0.0/8 不再下发：Android 17 的 IpPrefix/excludeRoute 会抛
            // IllegalArgumentException: Bad address；loopback 本就不经过 VPN。
            "169.254.0.0/16",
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

    /**
     * 进程内已启用的订阅缓存。每次 establish() 前从模块 ContentProvider 重新读取。
     */
    private volatile List<SubRef> cachedSubs = Collections.emptyList();

    /** 一条已启用的订阅引用（不含内容，内容按需读取并按 mtime 缓存）。 */
    private static final class SubRef {
        final String id;
        final String action;
        final long mtime;

        SubRef(String id, String action, long mtime) {
            this.id = id;
            this.action = action;
            this.mtime = mtime;
        }
    }

    /** 订阅解析结果缓存：订阅 ID → (mtime, 已合并的 Route 列表)。 */
    private final java.util.HashMap<String, Object[]> subRouteCache =
            new java.util.HashMap<String, Object[]>();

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

    // ---------------------------------------------------------------- 在线规则组订阅读取

    /** 每次 establish() 前重读已启用的订阅元数据。 */
    private void refreshSubsFromProvider() {
        List<SubRef> fromProvider = querySubsFromProvider();
        if (fromProvider != null) {
            cachedSubs = Collections.unmodifiableList(fromProvider);
            StringBuilder sb = new StringBuilder();
            for (SubRef s : fromProvider) {
                sb.append(s.id).append('(').append(s.action).append(") ");
            }
            XposedBridge.log(TAG + "从配置 Provider 加载规则组订阅: " + fromProvider.size()
                    + " 个 " + sb);
            return;
        }
        if (cachedSubs.isEmpty()) {
            cachedSubs = Collections.unmodifiableList(readShadowSubs());
        }
    }

    private List<SubRef> querySubsFromProvider() {
        Context ctx = appContext;
        if (ctx == null) return null;
        Cursor cursor = null;
        try {
            cursor = ctx.getContentResolver().query(SUBS_URI, new String[]{
                    COLUMN_SUB_ID, COLUMN_SUB_ACTION, COLUMN_SUB_MTIME
            }, null, null, null);
            if (cursor == null) return null;
            int idxId = cursor.getColumnIndex(COLUMN_SUB_ID);
            int idxAction = cursor.getColumnIndex(COLUMN_SUB_ACTION);
            int idxMtime = cursor.getColumnIndex(COLUMN_SUB_MTIME);
            if (idxId < 0 || idxAction < 0 || idxMtime < 0) {
                XposedBridge.log(TAG + "订阅 Provider 缺少列: id=" + idxId
                        + " action=" + idxAction + " mtime=" + idxMtime
                        + "，cols=" + Arrays.toString(cursor.getColumnNames()));
                return null;
            }
            List<SubRef> result = new ArrayList<SubRef>();
            while (cursor.moveToNext()) {
                String id = cursor.getString(idxId);
                String action = cursor.getString(idxAction);
                long mtime = cursor.getLong(idxMtime);
                if (id == null || id.trim().isEmpty()) continue;
                if (!RULE_PROXY.equals(action) && !RULE_DIRECT.equals(action)) {
                    action = RULE_DIRECT;
                }
                result.add(new SubRef(id.trim(), action, mtime));
            }
            return result;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "读取规则组订阅 Provider 失败: " + t);
            return null;
        } finally {
            if (cursor != null) {
                try { cursor.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Provider 不可用时的兜底：影子文件每行为 "id|action|mtime"。 */
    private List<SubRef> readShadowSubs() {
        File f = new File(SHADOW_SUBS_PATH);
        if (!f.exists()) return Collections.emptyList();
        List<SubRef> out = new ArrayList<SubRef>();
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader(f));
            String line;
            while ((line = br.readLine()) != null) {
                String[] parts = line.trim().split("\\|");
                if (parts.length < 2 || parts[0].isEmpty()) continue;
                String action = RULE_PROXY.equals(parts[1]) ? RULE_PROXY : RULE_DIRECT;
                long mtime = 0L;
                if (parts.length >= 3) {
                    try { mtime = Long.parseLong(parts[2]); } catch (Throwable ignored) {}
                }
                out.add(new SubRef(parts[0], action, mtime));
            }
            XposedBridge.log(TAG + "从影子文件加载规则组订阅: " + out.size() + " 个");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "读取影子规则组订阅失败: " + t);
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        return out;
    }

    /**
     * 读取并解析某个订阅的网段，结果按 mtime 缓存。
     * 内容通过 ConfigProvider 的 openFile 流式读取，避免上万条塞进 Cursor。
     * 解析失败返回空列表，不影响其它规则。
     */
    @SuppressWarnings("unchecked")
    private synchronized List<Route> subRoutes(SubRef sub) {
        Object[] cached = subRouteCache.get(sub.id);
        if (cached != null && cached[0] instanceof Long && (Long) cached[0] == sub.mtime) {
            return (List<Route>) cached[1];
        }

        List<String> lines = readSubLines(sub.id);
        List<Route> parsed = new ArrayList<Route>();
        if (lines != null) {
            for (String s : lines) {
                Route r = parse(s);
                if (r != null) parsed.add(r);
            }
        }
        List<Route> merged = merge(parsed);
        XposedBridge.log(TAG + "加载规则组订阅 " + sub.id + ": "
                + (lines == null ? 0 : lines.size()) + " 条，合并后 " + merged.size() + " 条");
        subRouteCache.put(sub.id, new Object[]{sub.mtime, merged});
        return merged;
    }

    /** 通过 ConfigProvider 以只读文件流读取订阅内容；读不到返回 null。 */
    private List<String> readSubLines(String subId) {
        Context ctx = appContext;
        if (ctx == null) return null;
        java.io.InputStream in = null;
        BufferedReader br = null;
        try {
            in = ctx.getContentResolver().openInputStream(Uri.parse(SUB_FILE_PREFIX + subId));
            if (in == null) return null;
            br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            List<String> out = new ArrayList<String>();
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty() && !line.startsWith("#")) out.add(line);
            }
            return out;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "读取规则组内容失败 " + subId + ": " + t);
            return null;
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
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
                            // 2.2 读取最新已启用的在线规则组订阅
                            refreshSubsFromProvider();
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
                            refreshSubsFromProvider();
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

        if (list.size() > MAX_EXCLUDE_ROUTES) {
            XposedBridge.log(TAG + "排除路由 " + list.size() + " 条超过上限 " + MAX_EXCLUDE_ROUTES
                    + "，仅下发前 " + MAX_EXCLUDE_ROUTES + " 条；其余网段仍走代理");
            list = list.subList(0, MAX_EXCLUDE_ROUTES);
        }

        long startMs = System.currentTimeMillis();
        List<InetAddress> protectedIps = st.getProtectedIpsSnapshot();
        List<IpPrefix> prefixes = new ArrayList<>(list.size());
        int splitCount = 0, failed = 0;

        for (Route r : list) {
            if (BLOCK_IPV6 && r.isV6()) continue;

            List<Route> safeSegments = subtractProtected(r, protectedIps);
            if (safeSegments.size() > 1 || safeSegments.isEmpty()) {
                splitCount++;
            }

            for (Route seg : safeSegments) {
                try {
                    prefixes.add(new IpPrefix(seg.addr, seg.len));
                } catch (Throwable e) {
                    if (failed++ == 0) {
                        XposedBridge.log(TAG + "排除路由构造失败(仅记录首个): "
                                + seg.addr.getHostAddress() + "/" + seg.len + " -> " + e);
                    }
                }
            }
        }

        long prepareMs = System.currentTimeMillis() - startMs;
        long injectStart = System.currentTimeMillis();
        int ok = 0;
        // 优先反射批量写入 mRoutes（O(N)）；失败则回退官方 excludeRoute（O(N²) 查重）
        boolean batchOk = injectExcludeRoutesBatch(builder, prefixes);
        if (batchOk) {
            ok = prefixes.size();
        } else {
            for (IpPrefix p : prefixes) {
                try {
                    builder.excludeRoute(p);
                    ok++;
                } catch (Throwable e) {
                    if (failed++ == 0) {
                        XposedBridge.log(TAG + "排除路由失败(仅记录首个): "
                                + p.getAddress().getHostAddress() + "/" + p.getPrefixLength()
                                + " -> " + e);
                    }
                }
            }
        }
        long injectMs = System.currentTimeMillis() - injectStart;

        long cost = System.currentTimeMillis() - startMs;
        XposedBridge.log(TAG + "排除路由完成，下发: " + ok + " 条，触发抠洞拆分: " + splitCount
                + " 处，失败: " + failed + "，批量注入: " + (batchOk ? "是" : "否")
                + "，耗时: " + cost + "ms（准备 " + prepareMs + "ms + 写入 " + injectMs + "ms）");
    }

    /**
     * 反射把排除路由批量写入 VpnService.Builder.mRoutes，绕过 AOSP addRoute() 内部的
     * findRouteIndexByDestination() 线性查重（每加一条扫全表，N 条为 O(N²)）。
     *
     * 先完整构造 RouteInfo 批次再改动 mRoutes；任何异常都返回 false，由调用方回退到
     * builder.excludeRoute() 逐条写入。同 destination 的已有路由按 addRoute 语义覆盖。
     */
    @SuppressWarnings("unchecked")
    private boolean injectExcludeRoutesBatch(VpnService.Builder builder, List<IpPrefix> prefixes) {
        if (prefixes.isEmpty()) return true;
        try {
            Object raw = XposedHelpers.getObjectField(builder, "mRoutes");
            if (!(raw instanceof List)) {
                XposedBridge.log(TAG + "反射批量注入: mRoutes 不是 List -> " + raw);
                return false;
            }
            List<Object> routes = (List<Object>) raw;

            Class<?> routeInfoCls = Class.forName("android.net.RouteInfo");
            int rtnThrow = 9;
            try {
                rtnThrow = XposedHelpers.getStaticIntField(routeInfoCls, "RTN_THROW");
            } catch (Throwable ignored) {
            }

            Constructor<?> fourArg = null, twoArg = null;
            for (Constructor<?> c : routeInfoCls.getDeclaredConstructors()) {
                Class<?>[] ps = c.getParameterTypes();
                if (ps.length == 4 && ps[0] == IpPrefix.class && ps[1] == InetAddress.class
                        && ps[2] == String.class && ps[3] == int.class) {
                    fourArg = c;
                } else if (ps.length == 2 && ps[0] == IpPrefix.class && ps[1] == int.class) {
                    twoArg = c;
                }
            }
            if (fourArg == null && twoArg == null) {
                XposedBridge.log(TAG + "反射批量注入: RouteInfo 无可用构造器");
                return false;
            }
            if (fourArg != null) fourArg.setAccessible(true);
            if (twoArg != null) twoArg.setAccessible(true);

            // 先构造完整批次：这一步失败时 mRoutes 尚未被改动
            List<Object> batch = new ArrayList<>(prefixes.size());
            for (IpPrefix p : prefixes) {
                Object ri = (fourArg != null)
                        ? fourArg.newInstance(p, null, null, rtnThrow)
                        : twoArg.newInstance(p, rtnThrow);
                batch.add(ri);
            }

            // 模拟 addRoute() 的同 destination 覆盖语义，避免 mRoutes 出现重复前缀
            Map<IpPrefix, Integer> existing = new HashMap<>();
            for (int i = 0; i < routes.size(); i++) {
                Object old = routes.get(i);
                if (old == null) continue;
                try {
                    Object dest = XposedHelpers.callMethod(old, "getDestination");
                    if (dest instanceof IpPrefix) existing.put((IpPrefix) dest, i);
                } catch (Throwable ignored) {
                }
            }

            List<Object> append = new ArrayList<>(batch.size());
            for (int i = 0; i < batch.size(); i++) {
                Integer idx = existing.get(prefixes.get(i));
                if (idx != null) {
                    routes.set(idx, batch.get(i));
                } else {
                    append.add(batch.get(i));
                }
            }
            routes.addAll(append);
            return true;
        } catch (Throwable t) {
            XposedBridge.log(TAG + "反射批量注入 mRoutes 失败，回退 excludeRoute: " + t);
            return false;
        }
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
     * 分层优先级（后者覆盖前者）：
     * 1. 内置私网/本地段 + cn_routes.txt（baseRoutes）；
     * 2. 已启用的 direct 订阅（如国内网段、私有地址）；
     * 3. 扣除内置 FORCE_PROXY_OVERRIDE + 已启用的 proxy 订阅（如 Google、Telegram）;
     * 4. 再叠加用户在规则页手写的 direct / proxy 规则 —— 用户规则优先级最高。
     */
    private List<Route> buildExcludeRoutes() {
        List<Route> base = new ArrayList<>(baseRoutes());

        // 2. 订阅中的 direct 组
        int subDirect = 0;
        List<Route> subProxy = new ArrayList<>();
        for (SubRef sub : cachedSubs) {
            List<Route> rs = subRoutes(sub);
            if (rs.isEmpty()) continue;
            if (RULE_DIRECT.equals(sub.action)) {
                base.addAll(rs);
                subDirect += rs.size();
            } else {
                subProxy.addAll(rs);
            }
        }

        // 3. 强制代理：先扣内置 override，再扣订阅 proxy 组
        List<Route> builtinProxy = new ArrayList<>();
        for (String cidr : FORCE_PROXY_OVERRIDE) {
            Route r = parse(cidr);
            if (r != null) builtinProxy.add(r);
        }
        builtinProxy.addAll(subProxy);

        List<Route> afterBuiltin = applyForceProxyOverrides(merge(base), builtinProxy);

        // 4. 用户规则：direct 追加、proxy 扣除，优先级最高
        List<Route> withUserDirect = new ArrayList<>(afterBuiltin);
        List<Route> userProxy = new ArrayList<>();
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
                userProxy.add(r);
                proxyCount++;
            } else if (RULE_DIRECT.equals(parts[0])) {
                withUserDirect.add(r);
                directCount++;
            } else {
                invalidCount++;
            }
        }

        List<Route> out = applyForceProxyOverrides(merge(withUserDirect), userProxy);

        XposedBridge.log(TAG + "应用 IP 规则: 订阅直连 " + subDirect + " 条，订阅代理 "
                + subProxy.size() + " 条；用户强制直连 " + directCount + " 条，强制代理 "
                + proxyCount + " 条，忽略 " + invalidCount + " 条；排除路由共 " + out.size() + " 条");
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
        // 两边都已合并为互不重叠、按起点升序的区间，可用单趟扫描做区间减法，
        // 避免 O(|base| × |sub|) 在内置规则组（数万条）下超时。
        List<BigInteger[]> cur = toMergedRanges(base, bits);
        List<BigInteger[]> cuts = toMergedRanges(sub, bits);

        List<BigInteger[]> out = new ArrayList<BigInteger[]>();
        int j = 0;
        for (BigInteger[] seg : cur) {
            BigInteger start = seg[0];
            BigInteger end = seg[1];
            // 跳过完全落在 seg 之前的 cut
            while (j < cuts.size() && cuts.get(j)[1].compareTo(start) < 0) {
                j++;
            }
            int k = j;
            boolean emptied = false;
            while (k < cuts.size() && cuts.get(k)[0].compareTo(end) <= 0) {
                BigInteger cutStart = cuts.get(k)[0];
                BigInteger cutEnd = cuts.get(k)[1];
                if (cutStart.compareTo(start) > 0) {
                    out.add(new BigInteger[]{start, cutStart.subtract(BigInteger.ONE)});
                }
                if (cutEnd.compareTo(end) >= 0) {
                    emptied = true;
                    break;
                }
                start = cutEnd.add(BigInteger.ONE);
                k++;
            }
            if (!emptied && start.compareTo(end) <= 0) {
                out.add(new BigInteger[]{start, end});
            }
        }
        return rangesToRoutes(out, bytes);
    }

    private List<String> readAssetLines() {
        return readAssetLines(ASSET_ROUTES);
    }

    /** 读取模块 APK 内指定 assets 路径的文本行；读不到返回 null。 */
    private List<String> readAssetLines(String assetPath) {
        String path = modulePath;
        if (path == null) return null;
        try (ZipFile zf = new ZipFile(path)) {
            ZipEntry e = zf.getEntry(assetPath);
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
            XposedBridge.log(TAG + "读取 " + assetPath + " 失败: " + t);
            return null;
        }
    }

    private static Route parse(String cidr) {
        try {
            int slash = cidr.indexOf('/');
            if (slash <= 0) return null;
            InetAddress a = toAddress(cidr.substring(0, slash));
            if (a == null) return null;
            // loopback 网段（127.0.0.0/8、::1）在 Android 17 上会被 IpPrefix/excludeRoute
            // 以 IllegalArgumentException: Bad address 拒绝，这里统一提前丢弃。
            if (isLoopbackRange(a)) return null;
            int len = Integer.parseInt(cidr.substring(slash + 1).trim());
            if (len < 0 || len > a.getAddress().length * 8) return null;
            return new Route(a, len);
        } catch (Throwable t) {
            return null;
        }
    }

    /** 判断地址是否属于 loopback 段：IPv4 127.0.0.0/8，IPv6 ::1。 */
    private static boolean isLoopbackRange(InetAddress a) {
        byte[] b = a.getAddress();
        if (b.length == 4) return (b[0] & 0xFF) == 127;
        if (b.length == 16) {
            for (int i = 0; i < 15; i++) {
                if (b[i] != 0) return false;
            }
            return b[15] == 1;
        }
        return false;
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

package com.zqstudio.easyxposed.utils;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 统一的代理分流配置存取层。
 *
 * 保存三类配置：
 * 1. 排除应用列表（勾选 = 直连不走代理）；
 * 2. IP/CIDR 手写规则（proxy = 强制走代理，direct = 强制直连）；
 * 3. 在线规则组订阅（每个订阅一份 CIDR 文本文件 + 元数据）。
 *
 * 关键点：
 * 1. 用 MODE_PRIVATE 写入，避免 API 24+ 使用 MODE_WORLD_READABLE 抛 SecurityException；
 * 2. commit() 同步落盘，配置开机/进程重启后仍然存在；
 * 3. Hook 侧通过本模块导出的 ContentProvider 读取，绕开 XSharedPreferences 在 SELinux
 *    category 隔离下无法读取其它 app 私有目录的问题；
 * 4. 规则组内容存成独立文件（filesDir/rulesets/<id>.list），不塞进 SharedPreferences，
 *    因为单个规则组可能有上万条网段；
 * 5. 不发送配置变更广播，也不触发加速器重连；改动只在下次建立代理隧道时生效。
 */
public final class ConfigStore {

    public static final String MODULE_PACKAGE = "com.zqstudio.easyxposed";
    public static final String PREF_NAME = "proxy_exclude_config";
    public static final String KEY_EXCLUDED = "excluded_packages";
    public static final String KEY_IP_RULES = "ip_rules";
    public static final String KEY_SUBS = "rule_subscriptions";
    public static final String KEY_VERSION = "config_version";

    /** 供 Hook 进程跨进程读取配置的 ContentProvider。 */
    public static final String AUTHORITY = "com.zqstudio.easyxposed.config";
    public static final String CONTENT_URI = "content://" + AUTHORITY + "/excluded";
    public static final String CONTENT_URI_RULES = "content://" + AUTHORITY + "/rules";
    public static final String CONTENT_URI_SUBS = "content://" + AUTHORITY + "/subs";
    /** 规则组内容文件：content://<authority>/sub/<id> */
    public static final String CONTENT_URI_SUB_FILE_PREFIX = "content://" + AUTHORITY + "/sub/";

    public static final String COLUMN_PACKAGE = "package_name";
    public static final String COLUMN_RULE = "rule";

    public static final String COLUMN_SUB_ID = "sub_id";
    public static final String COLUMN_SUB_ACTION = "sub_action";
    public static final String COLUMN_SUB_NAME = "sub_name";
    public static final String COLUMN_SUB_COUNT = "sub_count";
    public static final String COLUMN_SUB_MTIME = "sub_mtime";

    /** 规则动作：proxy = 强制走代理；direct = 强制直连。 */
    public static final String RULE_PROXY = "proxy";
    public static final String RULE_DIRECT = "direct";
    /** 规则字符串分隔符，格式为 "action|cidr"，例如 "proxy|203.208.32.0/19"。 */
    public static final String RULE_SEPARATOR = "|";

    /** 规则组文件目录名（位于 app 私有 filesDir 下）。 */
    public static final String SUBS_DIR = "rulesets";
    public static final String SUB_FILE_SUFFIX = ".list";

    /**
     * 内置可选规则组（来自 MetaCubeX/meta-rules-dat，纯文本 CIDR 列表）。
     * 用户在规则组页一键添加即可，不默认启用 —— 本模块的核心是劫持全部流量走加速器，
     * 默认必须保持"全部走代理"。
     */
    public static final String META_BASE =
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo-lite/geoip/";

    /** {id, 显示名, 相对 META_BASE 的文件名, 动作} */
    public static final String[][] PRESET_SUBS = {
            {"cn", "国内网段 (CN)", "cn.list", RULE_DIRECT},
            {"private", "私有/保留地址", "private.list", RULE_DIRECT},
            {"apple", "Apple 服务", "apple.list", RULE_PROXY},
            {"bilibili", "Bilibili", "bilibili.list", RULE_PROXY},
            {"telegram", "Telegram", "telegram.list", RULE_PROXY},
            {"google", "Google", "google.list", RULE_PROXY},
            {"netflix", "Netflix", "netflix.list", RULE_PROXY},
            {"twitter", "Twitter / X", "twitter.list", RULE_PROXY},
            {"facebook", "Facebook / Meta", "facebook.list", RULE_PROXY},
    };

    /** 影子配置文件：系统允许时可供 Hook 侧在 Provider 不可用时冷启动读取。 */
    public static final String SHADOW_PATH = "/data/local/tmp/easyxposed_excluded.cfg";
    public static final String SHADOW_RULES_PATH = "/data/local/tmp/easyxposed_rules.cfg";
    public static final String SHADOW_SUBS_PATH = "/data/local/tmp/easyxposed_subs.cfg";

    private static final Pattern IPV4_PATTERN =
            Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    /** 仅允许十六进制数字与冒号，避免 InetAddress.getByName 触发 DNS 解析。 */
    private static final Pattern IPV6_PATTERN = Pattern.compile("^[0-9a-fA-F:]+$");
    /** 规则组 ID 只允许字母数字下划线短横，防止路径穿越。 */
    private static final Pattern SUB_ID_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{1,48}$");

    private ConfigStore() {
    }

    // ------------------------------------------------------------------ 排除应用

    /** 读取排除列表；返回可变副本，调用方可安全地修改。 */
    public static Set<String> load(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        Set<String> raw = sp.getStringSet(KEY_EXCLUDED, null);
        return raw == null ? new HashSet<String>() : new HashSet<String>(raw);
    }

    /** 保存排除列表：同步落盘 + 变更计数 + 影子文件兜底。 */
    public static void save(Context ctx, Set<String> excluded) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        SharedPreferences.Editor e = sp.edit();
        e.putStringSet(KEY_EXCLUDED, excluded == null
                ? Collections.<String>emptySet()
                : new HashSet<String>(excluded));
        e.putLong(KEY_VERSION, sp.getLong(KEY_VERSION, 0L) + 1L);
        e.commit();
        writeShadow(SHADOW_PATH, excluded);
    }

    // ------------------------------------------------------------------ IP/CIDR 手写规则

    /** 读取规则列表，返回已排序的 "action|cidr" 字符串；非法项会被丢弃。 */
    public static List<String> loadRules(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        Set<String> raw = sp.getStringSet(KEY_IP_RULES, null);
        List<String> out = new ArrayList<String>();
        if (raw != null) {
            for (String rule : raw) {
                if (isValidRule(rule)) {
                    out.add(rule.trim());
                }
            }
        }
        Collections.sort(out, RULE_ORDER);
        return out;
    }

    /** 保存规则列表：同步落盘 + 变更计数 + 影子文件兜底。 */
    public static void saveRules(Context ctx, Collection<String> rules) {
        Set<String> clean = new HashSet<String>();
        if (rules != null) {
            for (String rule : rules) {
                if (isValidRule(rule)) {
                    clean.add(rule.trim());
                }
            }
        }
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        SharedPreferences.Editor e = sp.edit();
        e.putStringSet(KEY_IP_RULES, clean);
        e.putLong(KEY_VERSION, sp.getLong(KEY_VERSION, 0L) + 1L);
        e.commit();
        writeShadow(SHADOW_RULES_PATH, clean);
    }

    /**
     * 由动作与 CIDR 拼装规则字符串；参数非法时返回 null。
     *
     * @param action {@link #RULE_PROXY} 或 {@link #RULE_DIRECT}
     * @param cidr   例如 {@code 203.208.32.0/19}、{@code 2001:db8::/32}
     */
    public static String buildRule(String action, String cidr) {
        if (action == null || cidr == null) return null;
        String a = action.trim().toLowerCase();
        if (!RULE_PROXY.equals(a) && !RULE_DIRECT.equals(a)) return null;
        String normalized = normalizeCidr(cidr);
        if (normalized == null) return null;
        return a + RULE_SEPARATOR + normalized;
    }

    /** 拆分规则字符串；格式非法时返回 null。 */
    public static String[] splitRule(String rule) {
        if (!isValidRule(rule)) return null;
        String trimmed = rule.trim();
        int sep = trimmed.indexOf(RULE_SEPARATOR);
        return new String[]{
                trimmed.substring(0, sep),
                trimmed.substring(sep + RULE_SEPARATOR.length())
        };
    }

    public static boolean isValidRule(String rule) {
        if (rule == null) return false;
        String trimmed = rule.trim();
        int sep = trimmed.indexOf(RULE_SEPARATOR);
        if (sep <= 0 || sep == trimmed.length() - 1) return false;
        String action = trimmed.substring(0, sep);
        if (!RULE_PROXY.equals(action) && !RULE_DIRECT.equals(action)) return false;
        return normalizeCidr(trimmed.substring(sep + RULE_SEPARATOR.length())) != null;
    }

    /**
     * 校验并规范化 CIDR；非法返回 null。
     * 只接受 IP 字面量，不做 DNS 解析。
     */
    public static String normalizeCidr(String input) {
        if (input == null) return null;
        String s = input.trim();
        if (s.isEmpty()) return null;

        int slash = s.indexOf('/');
        if (slash <= 0 || slash == s.length() - 1) return null;
        String host = s.substring(0, slash).trim();
        String lenStr = s.substring(slash + 1).trim();

        int prefixLen;
        try {
            prefixLen = Integer.parseInt(lenStr);
        } catch (NumberFormatException e) {
            return null;
        }

        Matcher m4 = IPV4_PATTERN.matcher(host);
        if (m4.matches()) {
            for (int i = 1; i <= 4; i++) {
                int octet;
                try {
                    octet = Integer.parseInt(m4.group(i));
                } catch (NumberFormatException e) {
                    return null;
                }
                if (octet < 0 || octet > 255) return null;
            }
            if (prefixLen < 0 || prefixLen > 32) return null;
            return host + "/" + prefixLen;
        }

        // IPv6：只允许十六进制与冒号，交给 InetAddress 做字面量解析（不会触发 DNS）
        if (host.indexOf(':') >= 0 && IPV6_PATTERN.matcher(host).matches()) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                if (!(addr instanceof Inet6Address)) return null;
            } catch (Throwable t) {
                return null;
            }
            if (prefixLen < 0 || prefixLen > 128) return null;
            return host + "/" + prefixLen;
        }

        return null;
    }

    /**
     * 从订阅文本的一行中提取 CIDR；不是 IP 网段则返回 null。
     *
     * 兼容三种常见写法：
     * - 纯网段：{@code 1.2.3.0/24}
     * - classical 文本：{@code IP-CIDR,1.2.3.0/24,DIRECT,no-resolve}
     * - 带前缀的 classical：{@code IP-CIDR6,2001:db8::/32,DIRECT}
     *
     * 域名类行（DOMAIN / DOMAIN-SUFFIX / GEOSITE / PROCESS-NAME 等）一律返回 null ——
     * VpnService.Builder 只处理 IP 路由，看不到域名。
     */
    public static String extractCidrFromLine(String line) {
        if (line == null) return null;
        String s = line.trim();
        if (s.isEmpty() || s.startsWith("#") || s.startsWith("//") || s.startsWith(";")) {
            return null;
        }

        String candidate = s;
        if (s.indexOf(',') >= 0) {
            String[] parts = s.split(",");
            if (parts.length < 2) return null;
            String type = parts[0].trim().toUpperCase();
            if (!type.startsWith("IP-CIDR") && !type.startsWith("IP6-CIDR")
                    && !type.startsWith("IPCIDR")) {
                return null;
            }
            candidate = parts[1].trim();
        }

        // 去掉可能存在的引号与注释后缀
        candidate = candidate.replace("\"", "").replace("'", "").trim();
        int hash = candidate.indexOf('#');
        if (hash > 0) candidate = candidate.substring(0, hash).trim();

        return normalizeCidr(candidate);
    }

    private static final Comparator<String> RULE_ORDER = new Comparator<String>() {
        @Override
        public int compare(String a, String b) {
            String[] pa = splitRule(a);
            String[] pb = splitRule(b);
            if (pa == null || pb == null) return a.compareTo(b);
            // proxy 排前面，便于界面上先看到强制代理规则
            if (!pa[0].equals(pb[0])) {
                return RULE_PROXY.equals(pa[0]) ? -1 : 1;
            }
            return pa[1].compareToIgnoreCase(pb[1]);
        }
    };

    // ------------------------------------------------------------------ 在线规则组订阅

    /** 一条在线规则组订阅。 */
    public static final class Subscription {
        public String id;
        public String name;
        public String url;
        public String action;
        public boolean enabled;
        /** 最近一次成功下载解析出的网段条数。 */
        public int count;
        /** 规则组文件最近修改时间；Hook 侧据此判断是否需要重新解析。 */
        public long mtime;
        /** 最近一次下载的错误信息，成功时为 null。 */
        public String error;

        public Subscription() {
        }

        public Subscription(String id, String name, String url, String action) {
            this.id = id;
            this.name = name;
            this.url = url;
            this.action = action;
            this.enabled = true;
        }

        JSONObject toJson() {
            JSONObject o = new JSONObject();
            try {
                o.put("id", id);
                o.put("name", name);
                o.put("url", url);
                o.put("action", action);
                o.put("enabled", enabled);
                o.put("count", count);
                o.put("mtime", mtime);
                if (error != null) o.put("error", error);
            } catch (Throwable ignored) {
            }
            return o;
        }

        static Subscription fromJson(JSONObject o) {
            if (o == null) return null;
            String id = o.optString("id", "");
            if (!isValidSubId(id)) return null;
            Subscription s = new Subscription();
            s.id = id;
            s.name = o.optString("name", id);
            s.url = o.optString("url", "");
            String action = o.optString("action", RULE_DIRECT);
            s.action = RULE_PROXY.equals(action) ? RULE_PROXY : RULE_DIRECT;
            s.enabled = o.optBoolean("enabled", true);
            s.count = o.optInt("count", 0);
            s.mtime = o.optLong("mtime", 0L);
            s.error = o.has("error") ? o.optString("error", null) : null;
            return s;
        }
    }

    public static boolean isValidSubId(String id) {
        return id != null && SUB_ID_PATTERN.matcher(id).matches();
    }

    /** 读取全部订阅（含未启用的）；返回可变列表。 */
    public static List<Subscription> loadSubs(Context ctx) {
        List<Subscription> out = new ArrayList<Subscription>();
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        String raw = sp.getString(KEY_SUBS, null);
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                Subscription s = Subscription.fromJson(arr.optJSONObject(i));
                if (s != null) out.add(s);
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    /** 保存全部订阅：同步落盘 + 影子文件兜底。 */
    public static void saveSubs(Context ctx, Collection<Subscription> subs) {
        JSONArray arr = new JSONArray();
        List<String> shadow = new ArrayList<String>();
        if (subs != null) {
            for (Subscription s : subs) {
                if (s == null || !isValidSubId(s.id)) continue;
                arr.put(s.toJson());
                // 影子文件只带 Hook 需要的最小字段：id|action|mtime
                shadow.add(s.id + "|" + s.action + "|" + s.mtime);
            }
        }
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        SharedPreferences.Editor e = sp.edit();
        e.putString(KEY_SUBS, arr.toString());
        e.putLong(KEY_VERSION, sp.getLong(KEY_VERSION, 0L) + 1L);
        e.commit();
        writeShadow(SHADOW_SUBS_PATH, shadow);
    }

    /** 规则组内容文件：<filesDir>/rulesets/<id>.list */
    public static File subFile(Context ctx, String id) {
        File dir = new File(ctx.getFilesDir(), SUBS_DIR);
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        return new File(dir, id + SUB_FILE_SUFFIX);
    }

    /** 删除规则组内容文件。 */
    public static void deleteSubFile(Context ctx, String id) {
        if (!isValidSubId(id)) return;
        File f = subFile(ctx, id);
        if (f.exists()) {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    /** 内置规则组 ID → 显示名；未知返回 null。 */
    public static String presetName(String id) {
        for (String[] p : PRESET_SUBS) {
            if (p[0].equals(id)) return p[1];
        }
        return null;
    }

    /** 内置规则组 ID → 完整订阅地址；未知返回 null。 */
    public static String presetUrl(String id) {
        for (String[] p : PRESET_SUBS) {
            if (p[0].equals(id)) return META_BASE + p[2];
        }
        return null;
    }

    /** 内置规则组 ID → 动作；未知返回 null。 */
    public static String presetAction(String id) {
        for (String[] p : PRESET_SUBS) {
            if (p[0].equals(id)) return p[3];
        }
        return null;
    }

    /**
     * 为一个订阅地址生成备用镜像。
     * raw.githubusercontent.com 在部分网络下不可达时，可回退到 jsDelivr。
     */
    public static List<String> mirrorUrls(String url) {
        List<String> out = new ArrayList<String>();
        if (url == null) return out;
        out.add(url);
        final String rawPrefix = "https://raw.githubusercontent.com/";
        if (url.startsWith(rawPrefix)) {
            String rest = url.substring(rawPrefix.length());
            int firstSlash = rest.indexOf('/');
            if (firstSlash > 0) {
                String owner = rest.substring(0, firstSlash);
                String tail = rest.substring(firstSlash + 1);
                int secondSlash = tail.indexOf('/');
                if (secondSlash > 0) {
                    String repo = tail.substring(0, secondSlash);
                    String path = tail.substring(secondSlash + 1);
                    out.add("https://cdn.jsdelivr.net/gh/" + owner + "/" + repo + "@" + path);
                    out.add("https://fastly.jsdelivr.net/gh/" + owner + "/" + repo + "@" + path);
                }
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ 影子文件

    /**
     * 写影子配置到 /data/local/tmp。
     * 该目录通常是 shell_data_file，普通 app 未必有写权限；失败无妨，
     * 主通道是 {@link ConfigProvider}。
     */
    private static void writeShadow(String path, Collection<String> values) {
        StringBuilder sb = new StringBuilder();
        if (values != null) {
            for (String v : values) {
                if (v != null && !v.isEmpty()) {
                    sb.append(v).append('\n');
                }
            }
        }
        FileOutputStream fos = null;
        try {
            File f = new File(path);
            fos = new FileOutputStream(f, false);
            fos.write(sb.toString().getBytes("UTF-8"));
            fos.flush();
        } catch (Throwable ignored) {
            // 无写权限时忽略：Provider 是主路径
        } finally {
            if (fos != null) {
                try { fos.close(); } catch (Throwable ignored) {}
            }
        }
    }
}

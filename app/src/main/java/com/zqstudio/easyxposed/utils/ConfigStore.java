package com.zqstudio.easyxposed.utils;

import android.content.Context;
import android.content.SharedPreferences;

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
 * 保存两类配置：
 * 1. 排除应用列表（勾选 = 直连不走代理）；
 * 2. IP/CIDR 规则列表（proxy = 强制走代理，direct = 强制直连）。
 *
 * 关键点：
 * 1. 用 MODE_PRIVATE 写入，避免 API 24+ 使用 MODE_WORLD_READABLE 抛 SecurityException；
 * 2. commit() 同步落盘，配置开机/进程重启后仍然存在；
 * 3. Hook 侧通过本模块导出的 ContentProvider 读取，绕开 XSharedPreferences 在 SELinux
 *    category 隔离下无法读取其它 app 私有目录的问题；
 * 4. 额外写一份影子配置到 /data/local/tmp（如果系统允许），作为 Provider 不可用时的兜底；
 * 5. 不发送配置变更广播，也不触发加速器重连；改动只在下次建立代理隧道时生效。
 */
public final class ConfigStore {

    public static final String MODULE_PACKAGE = "com.zqstudio.easyxposed";
    public static final String PREF_NAME = "proxy_exclude_config";
    public static final String KEY_EXCLUDED = "excluded_packages";
    public static final String KEY_IP_RULES = "ip_rules";
    public static final String KEY_VERSION = "config_version";

    /** 供 Hook 进程跨进程读取配置的 ContentProvider。 */
    public static final String AUTHORITY = "com.zqstudio.easyxposed.config";
    public static final String CONTENT_URI = "content://" + AUTHORITY + "/excluded";
    public static final String CONTENT_URI_RULES = "content://" + AUTHORITY + "/rules";
    public static final String COLUMN_PACKAGE = "package_name";
    public static final String COLUMN_RULE = "rule";

    /** 规则动作：proxy = 强制走代理；direct = 强制直连。 */
    public static final String RULE_PROXY = "proxy";
    public static final String RULE_DIRECT = "direct";
    /** 规则字符串分隔符，格式为 "action|cidr"，例如 "proxy|203.208.32.0/19"。 */
    public static final String RULE_SEPARATOR = "|";

    /** 影子配置文件：系统允许时可供 Hook 侧在 Provider 不可用时冷启动读取。 */
    public static final String SHADOW_PATH = "/data/local/tmp/easyxposed_excluded.cfg";
    public static final String SHADOW_RULES_PATH = "/data/local/tmp/easyxposed_rules.cfg";

    private static final Pattern IPV4_PATTERN =
            Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    /** 仅允许十六进制数字与冒号，避免 InetAddress.getByName 触发 DNS 解析。 */
    private static final Pattern IPV6_PATTERN = Pattern.compile("^[0-9a-fA-F:]+$");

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

    // ------------------------------------------------------------------ IP/CIDR 规则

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

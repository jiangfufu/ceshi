package com.zqstudio.easyxposed.utils;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;

import java.io.File;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * 统一的排除应用配置存取层。
 *
 * 关键点：
 * 1. 用 MODE_PRIVATE 写入，避免 API 24+ 使用 MODE_WORLD_READABLE 抛 SecurityException；
 * 2. commit() 同步落盘；
 * 3. 每次变更递增版本号并发送广播，且【把排除列表直接放进 Intent extra】——
 *    这是跨进程传递配置最可靠的方式，绕开 XSharedPreferences 在 SELinux 下
 *    无法读取其它 app 私有目录（app_data_file category 隔离）的问题；
 * 4. 额外写一份影子配置到 /data/local/tmp（shell_data_file，所有 app 可读），
 *    供 Hook 侧在进程重启后、尚未收到广播时冷启动读取。
 */
public final class ConfigStore {

    public static final String MODULE_PACKAGE = "com.zqstudio.easyxposed";
    public static final String PREF_NAME = "proxy_exclude_config";
    public static final String KEY_EXCLUDED = "excluded_packages";
    public static final String KEY_VERSION = "config_version";
    public static final String ACTION_CONFIG_CHANGED = "com.zqstudio.easyxposed.CONFIG_CHANGED";
    /** 广播里携带排除列表的 extra key（String[]）。 */
    public static final String EXTRA_EXCLUDED = "excluded_packages_extra";
    /** 影子配置文件：/data/local/tmp 属 shell_data_file，普通 app 均可读。 */
    public static final String SHADOW_PATH = "/data/local/tmp/easyxposed_excluded.cfg";

    private ConfigStore() {
    }

    /** 读取排除列表；返回可变副本，调用方可安全地修改。 */
    public static Set<String> load(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        Set<String> raw = sp.getStringSet(KEY_EXCLUDED, null);
        return raw == null ? new HashSet<String>() : new HashSet<String>(raw);
    }

    /** 保存排除列表：同步落盘 + 变更计数 + 影子文件。 */
    public static void save(Context ctx, Set<String> excluded) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        SharedPreferences.Editor e = sp.edit();
        e.putStringSet(KEY_EXCLUDED, excluded == null
                ? Collections.<String>emptySet()
                : new HashSet<String>(excluded));
        e.putLong(KEY_VERSION, sp.getLong(KEY_VERSION, 0L) + 1L);
        e.commit();
        writeShadow(excluded);
    }

    /** 广播配置变更，并把排除列表放进 Intent，Hook 侧据此即时生效。 */
    public static void notifyChanged(Context ctx, Set<String> excluded) {
        try {
            Intent i = new Intent(ACTION_CONFIG_CHANGED);
            String[] arr = excluded == null
                    ? new String[0]
                    : excluded.toArray(new String[excluded.size()]);
            i.putExtra(EXTRA_EXCLUDED, arr);
            ctx.sendBroadcast(i);
        } catch (Throwable ignored) {
        }
    }

    /** 兼容旧调用：从本地配置读取后广播。 */
    public static void notifyChanged(Context ctx) {
        notifyChanged(ctx, load(ctx));
    }

    /**
     * 写影子配置到 /data/local/tmp。该文件为 shell_data_file，所有 app 可读，
     * 供 Hook 侧在冷启动（还没收到广播）时读取。每行一个包名。
     */
    private static void writeShadow(Set<String> excluded) {
        StringBuilder sb = new StringBuilder();
        if (excluded != null) {
            for (String pkg : excluded) {
                if (pkg != null && !pkg.isEmpty()) {
                    sb.append(pkg).append('\n');
                }
            }
        }
        java.io.FileOutputStream fos = null;
        try {
            File f = new File(SHADOW_PATH);
            fos = new java.io.FileOutputStream(f, false);
            fos.write(sb.toString().getBytes("UTF-8"));
            fos.flush();
        } catch (Throwable ignored) {
            // /data/local/tmp 通常不可被普通 app 写；失败无妨，广播通道是主路径
        } finally {
            if (fos != null) {
                try { fos.close(); } catch (Throwable ignored) {}
            }
        }
    }
}

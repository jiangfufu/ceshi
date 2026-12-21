package com.zqstudio.easyxposed.utils;

import android.content.Context;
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
 * 2. commit() 同步落盘，配置开机/进程重启后仍然存在；
 * 3. Hook 侧通过本模块导出的 ContentProvider 读取，绕开 XSharedPreferences 在 SELinux
 *    category 隔离下无法读取其它 app 私有目录的问题；
 * 4. 额外写一份影子配置到 /data/local/tmp（如果系统允许），作为 Provider 不可用时的兜底；
 * 5. 不再发送配置变更广播，也不触发加速器重连；勾选后只在下次建立代理隧道时生效。
 */
public final class ConfigStore {

    public static final String MODULE_PACKAGE = "com.zqstudio.easyxposed";
    public static final String PREF_NAME = "proxy_exclude_config";
    public static final String KEY_EXCLUDED = "excluded_packages";
    public static final String KEY_VERSION = "config_version";

    /** 供 Hook 进程跨进程读取排除列表的 ContentProvider。 */
    public static final String AUTHORITY = "com.zqstudio.easyxposed.config";
    public static final String CONTENT_URI = "content://" + AUTHORITY + "/excluded";
    public static final String COLUMN_PACKAGE = "package_name";

    /** 影子配置文件：系统允许时可供 Hook 侧在 Provider 不可用时冷启动读取。 */
    public static final String SHADOW_PATH = "/data/local/tmp/easyxposed_excluded.cfg";

    private ConfigStore() {
    }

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
        writeShadow(excluded);
    }

    /**
     * 写影子配置到 /data/local/tmp。
     * 该文件通常是 shell_data_file，普通 app 未必有写权限；失败无妨，
     * 主通道是 {@link ConfigProvider}。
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
            // 无写权限时忽略：Provider 是主路径
        } finally {
            if (fos != null) {
                try { fos.close(); } catch (Throwable ignored) {}
            }
        }
    }
}

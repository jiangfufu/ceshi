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
 * 2. 写完后主动把 shared_prefs xml chmod 644，让运行在其它进程、以 root 权限执行的
 *    Xposed Hook 侧（XSharedPreferences）能够读取到最新配置；
 * 3. commit() 同步落盘，保证 UI 勾选后 Hook 侧立即能读到；
 * 4. 每次变更递增版本号并发送广播，Hook 侧据此触发隧道重建，实现“勾选即生效”。
 */
public final class ConfigStore {

    public static final String MODULE_PACKAGE = "com.zqstudio.easyxposed";
    public static final String PREF_NAME = "proxy_exclude_config";
    public static final String KEY_EXCLUDED = "excluded_packages";
    public static final String KEY_VERSION = "config_version";
    public static final String ACTION_CONFIG_CHANGED = "com.zqstudio.easyxposed.CONFIG_CHANGED";

    private ConfigStore() {
    }

    /** 读取排除列表；返回可变副本，调用方可安全地修改。 */
    public static Set<String> load(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        Set<String> raw = sp.getStringSet(KEY_EXCLUDED, null);
        return raw == null ? new HashSet<String>() : new HashSet<String>(raw);
    }

    /** 保存排除列表：同步落盘 + 变更计数 + 开放读取权限。 */
    public static void save(Context ctx, Set<String> excluded) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        SharedPreferences.Editor e = sp.edit();
        e.putStringSet(KEY_EXCLUDED, excluded == null
                ? Collections.<String>emptySet()
                : new HashSet<String>(excluded));
        e.putLong(KEY_VERSION, sp.getLong(KEY_VERSION, 0L) + 1L);
        e.commit();
        makeWorldReadable(ctx);
    }

    /** 广播配置变更，Hook 侧收到后重建 VPN 隧道以应用最新排除列表。 */
    public static void notifyChanged(Context ctx) {
        try {
            Intent i = new Intent(ACTION_CONFIG_CHANGED);
            ctx.sendBroadcast(i);
        } catch (Throwable ignored) {
        }
    }

    /** 把 shared_prefs 文件权限置为 644，供 XSharedPreferences 跨进程读取。 */
    private static void makeWorldReadable(Context ctx) {
        try {
            File prefsDir = new File(ctx.getFilesDir().getParentFile(), "shared_prefs");
            File f = new File(prefsDir, PREF_NAME + ".xml");
            if (f.exists()) {
                //noinspection ResultOfMethodCallIgnored
                f.setReadable(true, false);
                //noinspection ResultOfMethodCallIgnored
                f.setWritable(true, false);
            }
        } catch (Throwable ignored) {
        }
    }
}

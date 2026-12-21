package com.zqstudio.easyxposed.utils;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.UriMatcher;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * 把模块保存的配置暴露给 Hook 进程读取。
 *
 * XSharedPreferences 在 SELinux category 隔离下无法跨进程读取模块私有目录，
 * 而 /data/local/tmp 又不一定可写。ContentProvider 是 Android 官方跨进程数据共享方式：
 * 目标进程只要能查询 content://com.zqstudio.easyxposed.config/excluded，
 * 系统就会按需启动本模块进程并从 SharedPreferences 读取最新持久化配置。
 *
 * 提供的只读 URI：
 * - /excluded → 排除应用包名列表
 * - /rules    → IP/CIDR 规则列表（"proxy|cidr" / "direct|cidr"）
 *
 * 这里只开放读取，不开放写入；写入仍然只能由配置页完成。
 */
public class ConfigProvider extends ContentProvider {

    private static final int CODE_EXCLUDED = 1;
    private static final int CODE_RULES = 2;

    private static final UriMatcher URI_MATCHER = new UriMatcher(UriMatcher.NO_MATCH);

    static {
        URI_MATCHER.addURI(ConfigStore.AUTHORITY, "excluded", CODE_EXCLUDED);
        URI_MATCHER.addURI(ConfigStore.AUTHORITY, "rules", CODE_RULES);
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        if (uri == null) {
            throw new IllegalArgumentException("Null URI");
        }

        int code = URI_MATCHER.match(uri);
        if (code == CODE_EXCLUDED) {
            return queryExcluded();
        }
        if (code == CODE_RULES) {
            return queryRules();
        }
        throw new IllegalArgumentException("Unknown URI: " + uri);
    }

    private Cursor queryExcluded() {
        Set<String> packages = ConfigStore.load(getContext());
        List<String> sorted = new ArrayList<String>(packages);
        Collections.sort(sorted);

        MatrixCursor cursor = new MatrixCursor(new String[]{ConfigStore.COLUMN_PACKAGE});
        for (String pkg : sorted) {
            if (pkg != null && !pkg.isEmpty()) {
                cursor.addRow(new Object[]{pkg});
            }
        }
        return cursor;
    }

    private Cursor queryRules() {
        List<String> rules = ConfigStore.loadRules(getContext());

        MatrixCursor cursor = new MatrixCursor(new String[]{ConfigStore.COLUMN_RULE});
        for (String rule : rules) {
            if (rule != null && !rule.isEmpty()) {
                cursor.addRow(new Object[]{rule});
            }
        }
        return cursor;
    }

    @Override
    public String getType(Uri uri) {
        int code = uri == null ? UriMatcher.NO_MATCH : URI_MATCHER.match(uri);
        if (code == CODE_EXCLUDED) {
            return "vnd.android.cursor.dir/vnd." + ConfigStore.AUTHORITY + ".excluded";
        }
        if (code == CODE_RULES) {
            return "vnd.android.cursor.dir/vnd." + ConfigStore.AUTHORITY + ".rules";
        }
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("read-only provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("read-only provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("read-only provider");
    }
}

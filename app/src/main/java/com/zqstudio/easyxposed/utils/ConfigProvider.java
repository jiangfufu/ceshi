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
 * 把模块保存的排除应用列表暴露给 Hook 进程读取。
 *
 * XSharedPreferences 在 SELinux category 隔离下无法跨进程读取模块私有目录，
 * 而 /data/local/tmp 又不一定可写。ContentProvider 是 Android 官方跨进程数据共享方式：
 * 目标进程只要能查询 content://com.zqstudio.easyxposed.config/excluded，
 * 系统就会按需启动本模块进程并从 SharedPreferences 读取最新持久化配置。
 *
 * 这里只开放读取，不开放写入；写入仍然只能由配置页完成。
 */
public class ConfigProvider extends ContentProvider {

    private static final int CODE_EXCLUDED = 1;

    private static final UriMatcher URI_MATCHER = new UriMatcher(UriMatcher.NO_MATCH);

    static {
        URI_MATCHER.addURI(ConfigStore.AUTHORITY, "excluded", CODE_EXCLUDED);
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        if (uri == null || URI_MATCHER.match(uri) != CODE_EXCLUDED) {
            throw new IllegalArgumentException("Unknown URI: " + uri);
        }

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

    @Override
    public String getType(Uri uri) {
        if (uri != null && URI_MATCHER.match(uri) == CODE_EXCLUDED) {
            return "vnd.android.cursor.dir/vnd." + ConfigStore.AUTHORITY + ".excluded";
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

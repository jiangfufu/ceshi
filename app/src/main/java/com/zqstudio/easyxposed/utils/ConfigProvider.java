package com.zqstudio.easyxposed.utils;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.UriMatcher;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileNotFoundException;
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
 * - /excluded   → 排除应用包名列表
 * - /rules      → IP/CIDR 手写规则列表（"proxy|cidr" / "direct|cidr"）
 * - /subs       → 已启用的规则组订阅元数据（id / action / mtime）
 * - /sub/<id>   → 某个规则组的 CIDR 文本文件（走 openFile 流式读取，不占 Cursor 缓冲区）
 *
 * 这里只开放读取，不开放写入；写入仍然只能由配置页完成。
 */
public class ConfigProvider extends ContentProvider {

    private static final int CODE_EXCLUDED = 1;
    private static final int CODE_RULES = 2;
    private static final int CODE_SUBS = 3;
    private static final int CODE_SUB_FILE = 4;

    private static final UriMatcher URI_MATCHER = new UriMatcher(UriMatcher.NO_MATCH);

    static {
        URI_MATCHER.addURI(ConfigStore.AUTHORITY, "excluded", CODE_EXCLUDED);
        URI_MATCHER.addURI(ConfigStore.AUTHORITY, "rules", CODE_RULES);
        URI_MATCHER.addURI(ConfigStore.AUTHORITY, "subs", CODE_SUBS);
        URI_MATCHER.addURI(ConfigStore.AUTHORITY, "sub/*", CODE_SUB_FILE);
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
        if (code == CODE_SUBS) {
            return querySubs();
        }
        if (code == CODE_SUB_FILE) {
            // 单个规则组内容走 openFile，这里返回一个空游标避免调用方误用
            MatrixCursor cursor = new MatrixCursor(new String[]{ConfigStore.COLUMN_SUB_ID});
            return cursor;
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

    /**
     * 只返回已启用、且本地已有内容文件的订阅。
     * mtime 取文件实际修改时间，Hook 侧据此判断是否需要重新解析。
     */
    private Cursor querySubs() {
        List<ConfigStore.Subscription> subs = ConfigStore.loadSubs(getContext());

        MatrixCursor cursor = new MatrixCursor(new String[]{
                ConfigStore.COLUMN_SUB_ID,
                ConfigStore.COLUMN_SUB_ACTION,
                ConfigStore.COLUMN_SUB_NAME,
                ConfigStore.COLUMN_SUB_COUNT,
                ConfigStore.COLUMN_SUB_MTIME
        });

        for (ConfigStore.Subscription s : subs) {
            if (s == null || !s.enabled) continue;
            File f = ConfigStore.subFile(getContext(), s.id);
            if (!f.exists()) continue;
            long mtime = f.lastModified();
            if (mtime <= 0L) mtime = s.mtime;
            cursor.addRow(new Object[]{s.id, s.action, s.name, s.count, mtime});
        }
        return cursor;
    }

    /**
     * 以只读文件描述符暴露规则组内容。
     * 规则组可能有上万条网段，走流式读取比塞进 Cursor 更稳。
     */
    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (uri == null) {
            throw new FileNotFoundException("Null URI");
        }
        if (URI_MATCHER.match(uri) != CODE_SUB_FILE) {
            throw new FileNotFoundException("Unsupported URI: " + uri);
        }

        String id = uri.getLastPathSegment();
        if (!ConfigStore.isValidSubId(id)) {
            throw new FileNotFoundException("Invalid subscription id: " + id);
        }

        File f = ConfigStore.subFile(getContext(), id);
        if (!f.exists()) {
            throw new FileNotFoundException("Subscription file not found: " + id);
        }
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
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
        if (code == CODE_SUBS) {
            return "vnd.android.cursor.dir/vnd." + ConfigStore.AUTHORITY + ".subs";
        }
        if (code == CODE_SUB_FILE) {
            return "text/plain";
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

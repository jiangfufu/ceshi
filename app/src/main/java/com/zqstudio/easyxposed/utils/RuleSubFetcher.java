package com.zqstudio.easyxposed.utils;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 在线规则组下载器。
 *
 * 做的事：
 * 1. 按订阅地址（必要时自动切备用镜像）拉取文本；
 * 2. 逐行过滤，只保留 IPv4/IPv6 网段，域名类规则全部丢弃；
 * 3. 去重后写入模块私有目录 filesDir/rulesets/<id>.list；
 * 4. 返回解析结果，供界面展示「导入 N 条，丢弃 M 条」。
 *
 * 为什么丢弃域名规则：Hook 层只改 VpnService.Builder 的 IP 路由表，
 * 看不到 Host / SNI，无法按域名分流。
 */
public final class RuleSubFetcher {

    private static final int CONNECT_TIMEOUT_MS = 15000;
    private static final int READ_TIMEOUT_MS = 40000;
    private static final int MAX_LINES = 400000;
    private static final int MAX_BYTES = 32 * 1024 * 1024;

    /** 下载解析结果。 */
    public static final class Result {
        /** 是否成功（成功时 error 为 null）。 */
        public boolean ok;
        /** 成功写入的网段条数。 */
        public int kept;
        /** 因不是 IP 网段而丢弃的行数（域名规则等）。 */
        public int dropped;
        /** 实际使用的下载地址。 */
        public String usedUrl;
        /** 解析出的网段（仅内部使用，下载成功后由 persist 消费）。 */
        List<String> cidrs;
        /** 失败原因。 */
        public String error;

        static Result fail(String error) {
            Result r = new Result();
            r.ok = false;
            r.error = error;
            return r;
        }
    }

    private RuleSubFetcher() {
    }

    /** 拉取并落盘一个订阅；失败时不覆盖已有文件。 */
    public static Result fetch(android.content.Context ctx, ConfigStore.Subscription sub) {
        if (ctx == null || sub == null) return Result.fail("订阅为空");
        if (!ConfigStore.isValidSubId(sub.id)) return Result.fail("订阅 ID 非法");
        if (sub.url == null || sub.url.trim().isEmpty()) return Result.fail("订阅地址为空");

        List<String> urls = ConfigStore.mirrorUrls(sub.url.trim());
        StringBuilder errors = new StringBuilder();
        for (String url : urls) {
            Result r = downloadOnce(url);
            if (r.ok) {
                r.usedUrl = url;
                return persist(ctx, sub, r);
            }
            if (errors.length() > 0) errors.append("；");
            errors.append(shorten(url)).append(" -> ").append(r.error);
        }
        return Result.fail(errors.toString());
    }

    private static Result downloadOnce(String url) {
        HttpURLConnection conn = null;
        InputStream in = null;
        BufferedReader br = null;
        try {
            URL u = new URL(url);
            conn = (HttpURLConnection) u.openConnection();
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("Accept", "text/plain, */*");
            conn.setRequestProperty("User-Agent", "EasyXposed-RuleSync/1.0");

            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) {
                return Result.fail("HTTP " + code);
            }

            in = conn.getInputStream();
            br = new BufferedReader(new InputStreamReader(in, "UTF-8"));

            Set<String> cidrs = new LinkedHashSet<String>();
            int dropped = 0;
            int lines = 0;
            int bytes = 0;
            String line;
            while ((line = br.readLine()) != null) {
                if (++lines > MAX_LINES) return Result.fail("规则行数超过上限");
                bytes += line.length() + 1;
                if (bytes > MAX_BYTES) return Result.fail("规则体积超过上限");

                String cidr = ConfigStore.extractCidrFromLine(line);
                if (cidr == null) {
                    String t = line.trim();
                    if (!t.isEmpty() && !t.startsWith("#") && !t.startsWith("//")) {
                        dropped++;
                    }
                    continue;
                }
                cidrs.add(cidr);
            }

            Result r = new Result();
            r.ok = true;
            r.kept = cidrs.size();
            r.dropped = dropped;
            r.cidrs = new ArrayList<String>(cidrs);
            return r;
        } catch (Throwable t) {
            return Result.fail(describe(t));
        } finally {
            closeQuietly(br);
            closeQuietly(in);
            if (conn != null) {
                try { conn.disconnect(); } catch (Throwable ignored) {}
            }
        }
    }

    /** 把解析结果写入订阅文件；写失败返回错误。 */
    private static Result persist(android.content.Context ctx,
                                  ConfigStore.Subscription sub, Result r) {
        File target = ConfigStore.subFile(ctx, sub.id);
        File tmp = new File(target.getParentFile(), sub.id + ".list.tmp");
        FileOutputStream fos = null;
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("# id=").append(sub.id).append('\n');
            sb.append("# url=").append(r.usedUrl).append('\n');
            sb.append("# count=").append(r.kept).append('\n');
            for (String cidr : r.cidrs) {
                sb.append(cidr).append('\n');
            }
            fos = new FileOutputStream(tmp, false);
            fos.write(sb.toString().getBytes("UTF-8"));
            fos.flush();
            fos.getFD().sync();
            closeQuietly(fos);
            fos = null;

            if (target.exists() && !target.delete()) {
                return Result.fail("无法替换旧规则文件");
            }
            if (!tmp.renameTo(target)) {
                return Result.fail("无法写入规则文件");
            }
        } catch (Throwable t) {
            return Result.fail("写入失败: " + describe(t));
        } finally {
            closeQuietly(fos);
            if (tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }

        sub.count = r.kept;
        sub.mtime = target.lastModified();
        sub.error = null;
        return r;
    }

    private static String shorten(String url) {
        if (url == null) return "";
        return url.length() <= 60 ? url : url.substring(0, 57) + "...";
    }

    private static String describe(Throwable t) {
        String msg = t.getMessage();
        String name = t.getClass().getSimpleName();
        return (msg == null || msg.isEmpty()) ? name : (name + ": " + msg);
    }

    private static void closeQuietly(java.io.Closeable c) {
        if (c == null) return;
        try { c.close(); } catch (Throwable ignored) {}
    }
}

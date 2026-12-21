package com.zqstudio.easyxposed;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.ListView;
import android.widget.TextView;

import androidx.appcompat.widget.SwitchCompat;

import com.zqstudio.easyxposed.utils.ConfigStore;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 代理分流配置页面。
 * 勾选 = 不走本模块代理（直连）；未勾选 = 默认走代理。
 * 任何勾选变更都会立即同步落盘并广播通知 Hook 侧重建隧道。
 */
public class MainActivity extends Activity {

    private final List<AppItem> allApps = new ArrayList<>();
    private final List<AppItem> filteredApps = new ArrayList<>();
    private Set<String> excludedPackages = new HashSet<>();
    private AppAdapter adapter;
    private TextView tvCount;
    private TextView tvTotal;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        excludedPackages = ConfigStore.load(this);
        // 打开配置页即广播一次当前列表，让各进程（含加速器 VPN 进程）同步最新配置，
        // 避免进程重启后、尚未勾选时缓存为空导致排除失效。
        ConfigStore.notifyChanged(this, excludedPackages);

        EditText etSearch = findViewById(R.id.et_search);
        ListView lvApps = findViewById(R.id.lv_apps);
        tvCount = findViewById(R.id.tv_count);
        tvTotal = findViewById(R.id.tv_total);
        Button btnSelectAll = findViewById(R.id.btn_select_all);
        Button btnClear = findViewById(R.id.btn_clear);

        adapter = new AppAdapter();
        lvApps.setAdapter(adapter);

        etSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                filterApps(s.toString());
            }
            @Override public void afterTextChanged(Editable s) {}
        });

        btnSelectAll.setOnClickListener(v -> {
            for (AppItem item : allApps) {
                excludedPackages.add(item.packageName);
            }
            commitAndNotify();
        });

        btnClear.setOnClickListener(v -> {
            excludedPackages.clear();
            commitAndNotify();
        });

        updateCount();
        loadApps();
    }

    /** 异步加载已安装应用，避免阻塞 UI。 */
    private void loadApps() {
        new Thread(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> packages = pm.getInstalledApplications(0);
            List<AppItem> tempList = new ArrayList<>();

            for (ApplicationInfo info : packages) {
                // 默认只列出第三方应用；如需显示系统应用，去掉此判断即可
                if ((info.flags & ApplicationInfo.FLAG_SYSTEM) != 0) {
                    continue;
                }
                AppItem item = new AppItem();
                item.label = pm.getApplicationLabel(info).toString();
                item.packageName = info.packageName;
                try {
                    item.icon = pm.getApplicationIcon(info);
                } catch (Throwable t) {
                    item.icon = null;
                }
                tempList.add(item);
            }

            // 已勾选的排前面，其余按名称排序
            final Set<String> snapshot = new HashSet<>(excludedPackages);
            Collections.sort(tempList, new Comparator<AppItem>() {
                @Override
                public int compare(AppItem a, AppItem b) {
                    boolean ac = snapshot.contains(a.packageName);
                    boolean bc = snapshot.contains(b.packageName);
                    if (ac != bc) return ac ? -1 : 1;
                    return a.label.compareToIgnoreCase(b.label);
                }
            });

            runOnUiThread(() -> {
                allApps.clear();
                allApps.addAll(tempList);
                tvTotal.setText(String.valueOf(allApps.size()));
                filterApps("");
            });
        }).start();
    }

    private void filterApps(String keyword) {
        filteredApps.clear();
        String lower = keyword.trim().toLowerCase();
        for (AppItem item : allApps) {
            if (lower.isEmpty()
                    || item.label.toLowerCase().contains(lower)
                    || item.packageName.toLowerCase().contains(lower)) {
                filteredApps.add(item);
            }
        }
        adapter.notifyDataSetChanged();
    }

    /** 保存配置并广播通知 Hook 侧实时生效。 */
    private void commitAndNotify() {
        ConfigStore.save(this, excludedPackages);
        ConfigStore.notifyChanged(this, excludedPackages);
        updateCount();
        adapter.notifyDataSetChanged();
    }

    private void togglePackage(String packageName, SwitchCompat sw) {
        if (excludedPackages.contains(packageName)) {
            excludedPackages.remove(packageName);
            sw.setChecked(false);
        } else {
            excludedPackages.add(packageName);
            sw.setChecked(true);
        }
        commitAndNotify();
    }

    private void updateCount() {
        tvCount.setText(String.valueOf(excludedPackages.size()));
    }

    static class AppItem {
        String label;
        String packageName;
        Drawable icon;
    }

    class AppAdapter extends BaseAdapter {
        @Override public int getCount() { return filteredApps.size(); }
        @Override public Object getItem(int position) { return filteredApps.get(position); }
        @Override public long getItemId(int position) { return position; }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            ViewHolder holder;
            if (convertView == null) {
                convertView = LayoutInflater.from(MainActivity.this)
                        .inflate(R.layout.app_item, parent, false);
                holder = new ViewHolder();
                holder.ivIcon = convertView.findViewById(R.id.iv_icon);
                holder.tvName = convertView.findViewById(R.id.tv_name);
                holder.tvPkg = convertView.findViewById(R.id.tv_pkg);
                holder.swExclude = convertView.findViewById(R.id.cb_exclude);
                convertView.setTag(holder);
            } else {
                holder = (ViewHolder) convertView.getTag();
            }

            final AppItem item = filteredApps.get(position);
            holder.ivIcon.setImageDrawable(item.icon);
            holder.tvName.setText(item.label);
            holder.tvPkg.setText(item.packageName);
            holder.swExclude.setChecked(excludedPackages.contains(item.packageName));

            // 整行点击切换勾选状态；Switch 本身不可点击，避免事件冲突
            final SwitchCompat sw = holder.swExclude;
            convertView.setOnClickListener(v -> togglePackage(item.packageName, sw));

            return convertView;
        }
    }

    static class ViewHolder {
        ImageView ivIcon;
        TextView tvName;
        TextView tvPkg;
        SwitchCompat swExclude;
    }
}

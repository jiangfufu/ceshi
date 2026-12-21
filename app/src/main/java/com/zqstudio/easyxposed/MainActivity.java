package com.zqstudio.easyxposed;

import android.app.Activity;
import android.content.Intent;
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
 * 任何勾选变更都会同步落盘；不打断当前连接，下次建立代理隧道时自动生效。
 * 页面同时提供 IP/CIDR 规则入口（强制代理 / 强制直连）。
 */
public class MainActivity extends Activity {

    private final List<AppItem> allApps = new ArrayList<>();
    private final List<AppItem> filteredApps = new ArrayList<>();
    private Set<String> excludedPackages = new HashSet<>();
    private AppAdapter adapter;
    private TextView tvCount;
    private TextView tvTotal;
    private TextView tvRulesCount;
    private TextView tvSubsCount;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        excludedPackages = ConfigStore.load(this);

        EditText etSearch = findViewById(R.id.et_search);
        ListView lvApps = findViewById(R.id.lv_apps);
        tvCount = findViewById(R.id.tv_count);
        tvTotal = findViewById(R.id.tv_total);
        tvRulesCount = findViewById(R.id.tv_rules_count);
        tvSubsCount = findViewById(R.id.tv_subs_count);
        Button btnSelectAll = findViewById(R.id.btn_select_all);
        Button btnClear = findViewById(R.id.btn_clear);
        View btnOpenRules = findViewById(R.id.btn_open_rules);
        View btnOpenSubs = findViewById(R.id.btn_open_subs);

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

        btnOpenRules.setOnClickListener(v ->
                startActivity(new Intent(MainActivity.this, RuleActivity.class)));

        btnOpenSubs.setOnClickListener(v ->
                startActivity(new Intent(MainActivity.this, SubActivity.class)));

        updateCount();
        updateRulesCount();
        updateSubsCount();
        loadApps();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // 从规则页/订阅页返回后刷新条数
        updateRulesCount();
        updateSubsCount();
    }

    private void updateRulesCount() {
        if (tvRulesCount != null) {
            tvRulesCount.setText(String.valueOf(ConfigStore.loadRules(this).size()));
        }
    }

    private void updateSubsCount() {
        if (tvSubsCount == null) return;
        int enabled = 0;
        for (ConfigStore.Subscription s : ConfigStore.loadSubs(this)) {
            if (s.enabled) enabled++;
        }
        tvSubsCount.setText(String.valueOf(enabled));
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

    /** 保存配置；不重连、不打断当前代理，下次建立隧道时读取最新列表。 */
    private void commitAndNotify() {
        ConfigStore.save(this, excludedPackages);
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

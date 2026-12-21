package com.zqstudio.easyxposed;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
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
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class MainActivity extends Activity {

    public static final String PREF_NAME = "proxy_exclude_config";
    public static final String KEY_EXCLUDED = "excluded_packages";

    private SharedPreferences prefs;
    private Set<String> excludedPackages = new HashSet<>();
    private final List<AppItem> allApps = new ArrayList<>();
    private final List<AppItem> filteredApps = new ArrayList<>();
    private AppAdapter adapter;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        try {
            // LSPosed 环境下使用 MODE_WORLD_READABLE 供 Hook 进程读取
            prefs = getSharedPreferences(PREF_NAME, Context.MODE_WORLD_READABLE);
        } catch (SecurityException e) {
            Toast.makeText(this, "请先在 LSPosed 中激活本模块再打开设置", Toast.LENGTH_LONG).show();
            prefs = getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        }

        excludedPackages = new HashSet<>(prefs.getStringSet(KEY_EXCLUDED, new HashSet<>()));

        EditText etSearch = findViewById(R.id.et_search);
        ListView lvApps = findViewById(R.id.lv_apps);

        adapter = new AppAdapter();
        lvApps.setAdapter(adapter);

        etSearch.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                filterApps(s.toString());
            }
            @Override public void afterTextChanged(Editable s) {}
        });

        loadApps();
    }

    private void loadApps() {
        new Thread(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> packages = pm.getInstalledApplications(0);
            List<AppItem> tempList = new ArrayList<>();

            for (ApplicationInfo info : packages) {
                // 过滤掉系统核心无图标应用，如需显示全部可去掉此判断
                if ((info.flags & ApplicationInfo.FLAG_SYSTEM) != 0) {
                    continue;
                }
                AppItem item = new AppItem();
                item.label = pm.getApplicationLabel(info).toString();
                item.packageName = info.packageName;
                item.icon = pm.getApplicationIcon(info);
                tempList.add(item);
            }

            // 已勾选的排在前面，其余按名称排序
            Collections.sort(tempList, (a, b) -> {
                boolean aChecked = excludedPackages.contains(a.packageName);
                boolean bChecked = excludedPackages.contains(b.packageName);
                if (aChecked != bChecked) return aChecked ? -1 : 1;
                return a.label.compareToIgnoreCase(b.label);
            });

            runOnUiThread(() -> {
                allApps.clear();
                allApps.addAll(tempList);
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

    private void saveExcluded() {
        prefs.edit().putStringSet(KEY_EXCLUDED, new HashSet<>(excludedPackages)).apply();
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
                        .inflate(android.R.layout.simple_list_item_multiple_choice, parent, false);
                // 为了显示图标和包名，使用代码动态构建简单的水平布局
                android.widget.LinearLayout row = new android.widget.LinearLayout(MainActivity.this);
                row.setOrientation(android.widget.LinearLayout.HORIZONTAL);
                row.setGravity(android.view.Gravity.CENTER_VERTICAL);
                row.setPadding(16, 16, 16, 16);

                ImageView iv = new ImageView(MainActivity.this);
                iv.setLayoutParams(new android.widget.LinearLayout.LayoutParams(96, 96));

                android.widget.LinearLayout textCol = new android.widget.LinearLayout(MainActivity.this);
                textCol.setOrientation(android.widget.LinearLayout.VERTICAL);
                android.widget.LinearLayout.LayoutParams colParams = new android.widget.LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                colParams.setMargins(24, 0, 16, 0);
                textCol.setLayoutParams(colParams);

                TextView tvName = new TextView(MainActivity.this);
                tvName.setTextSize(15);
                TextView tvPkg = new TextView(MainActivity.this);
                tvPkg.setTextSize(12);
                tvPkg.setTextColor(0xFF777777);

                textCol.addView(tvName);
                textCol.addView(tvPkg);

                CheckBox cb = new CheckBox(MainActivity.this);
                cb.setFocusable(false);
                cb.setClickable(false);

                row.addView(iv);
                row.addView(textCol);
                row.addView(cb);

                holder = new ViewHolder();
                holder.ivIcon = iv;
                holder.tvName = tvName;
                holder.tvPkg = tvPkg;
                holder.cbExclude = cb;

                convertView = row;
                convertView.setTag(holder);
            } else {
                holder = (ViewHolder) convertView.getTag();
            }

            AppItem item = filteredApps.get(position);
            holder.ivIcon.setImageDrawable(item.icon);
            holder.tvName.setText(item.label);
            holder.tvPkg.setText(item.packageName);
            holder.cbExclude.setChecked(excludedPackages.contains(item.packageName));

            convertView.setOnClickListener(v -> {
                if (excludedPackages.contains(item.packageName)) {
                    excludedPackages.remove(item.packageName);
                } else {
                    excludedPackages.add(item.packageName);
                }
                holder.cbExclude.setChecked(excludedPackages.contains(item.packageName));
                saveExcluded();
            });

            return convertView;
        }
    }

    static class ViewHolder {
        ImageView ivIcon;
        TextView tvName;
        TextView tvPkg;
        CheckBox cbExclude;
    }
}

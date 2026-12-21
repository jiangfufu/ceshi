package com.zqstudio.easyxposed;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.os.Bundle;
import android.text.InputType;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.widget.SwitchCompat;

import com.zqstudio.easyxposed.utils.ConfigStore;
import com.zqstudio.easyxposed.utils.RuleSubFetcher;

import java.io.File;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * 在线规则组订阅页。
 *
 * 每个订阅 = 一份在线 CIDR 列表 + 一个动作（强制代理 / 强制直连）+ 一个启用开关。
 * 订阅内容存放在模块私有目录 filesDir/rulesets/<id>.list，
 * 由 {@code ConfigProvider} 以只读文件流暴露给 Hook 进程。
 *
 * 规则默认全部关闭：模块的核心是劫持全部应用流量走加速器，
 * 打开「国内直连」这类组会把对应流量排除在隧道之外，因此必须由用户主动启用。
 *
 * 订阅变更不打断当前连接，下次建立代理隧道时生效。
 */
public class SubActivity extends Activity {

    private final List<ConfigStore.Subscription> subs = new ArrayList<ConfigStore.Subscription>();
    private SubAdapter adapter;
    private TextView tvCount;
    private TextView tvEmpty;
    private Button btnAddPreset;
    private Button btnAddCustom;
    private Button btnRefreshAll;
    private volatile boolean busy = false;

    private final SimpleDateFormat timeFmt =
            new SimpleDateFormat("MM-dd HH:mm", Locale.getDefault());

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_subs);

        tvCount = findViewById(R.id.tv_sub_count);
        tvEmpty = findViewById(R.id.tv_sub_empty);
        ListView lvSubs = findViewById(R.id.lv_subs);
        btnAddPreset = findViewById(R.id.btn_add_preset);
        btnAddCustom = findViewById(R.id.btn_add_custom);
        btnRefreshAll = findViewById(R.id.btn_refresh_all);

        adapter = new SubAdapter();
        lvSubs.setAdapter(adapter);

        reload();

        btnAddPreset.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showPresetDialog();
            }
        });

        btnAddCustom.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showCustomDialog();
            }
        });

        btnRefreshAll.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                refreshAll();
            }
        });
    }

    private void reload() {
        subs.clear();
        subs.addAll(ConfigStore.loadSubs(this));
        refreshView();
    }

    private void persist() {
        ConfigStore.saveSubs(this, subs);
    }

    private void refreshView() {
        int enabled = 0;
        int totalCidrs = 0;
        for (ConfigStore.Subscription s : subs) {
            if (s.enabled) {
                enabled++;
                totalCidrs += s.count;
            }
        }
        tvCount.setText(getString(R.string.sub_count_fmt, subs.size(), enabled, totalCidrs));
        tvEmpty.setVisibility(subs.isEmpty() ? View.VISIBLE : View.GONE);
        if (adapter != null) {
            adapter.notifyDataSetChanged();
        }
    }

    // ------------------------------------------------------------------ 添加

    /** 内置规则组多选添加；已添加的组不再出现。 */
    private void showPresetDialog() {
        if (busy) return;

        final List<String[]> candidates = new ArrayList<String[]>();
        for (String[] p : ConfigStore.PRESET_SUBS) {
            if (findById(p[0]) == null) {
                candidates.add(p);
            }
        }
        if (candidates.isEmpty()) {
            toast(getString(R.string.sub_preset_all_added));
            return;
        }

        final String[] labels = new String[candidates.size()];
        final boolean[] checked = new boolean[candidates.size()];
        for (int i = 0; i < candidates.size(); i++) {
            String[] p = candidates.get(i);
            boolean isProxy = ConfigStore.RULE_PROXY.equals(p[3]);
            labels[i] = p[1] + "  ·  " + (isProxy
                    ? getString(R.string.rule_badge_proxy)
                    : getString(R.string.rule_badge_direct));
        }

        new AlertDialog.Builder(this)
                .setTitle(R.string.sub_add_preset)
                .setMultiChoiceItems(labels, checked, new DialogInterface.OnMultiChoiceClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which, boolean isChecked) {
                        checked[which] = isChecked;
                    }
                })
                .setPositiveButton(R.string.sub_dialog_add, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        List<ConfigStore.Subscription> added =
                                new ArrayList<ConfigStore.Subscription>();
                        for (int i = 0; i < candidates.size(); i++) {
                            if (!checked[i]) continue;
                            String[] p = candidates.get(i);
                            ConfigStore.Subscription s = new ConfigStore.Subscription(
                                    p[0], p[1], ConfigStore.META_BASE + p[2], p[3]);
                            subs.add(s);
                            added.add(s);
                        }
                        if (added.isEmpty()) return;
                        persist();
                        refreshView();
                        fetchList(added);
                    }
                })
                .setNegativeButton(R.string.sub_dialog_cancel, null)
                .show();
    }

    /** 自定义订阅：填名称 + 地址，动作默认强制直连，添加后可再切换。 */
    private void showCustomDialog() {
        if (busy) return;

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        box.setPadding(pad, pad, pad, pad);

        final EditText etName = new EditText(this);
        etName.setHint(R.string.sub_custom_name_hint);
        etName.setSingleLine(true);
        box.addView(etName);

        final EditText etUrl = new EditText(this);
        etUrl.setHint(R.string.sub_custom_url_hint);
        etUrl.setSingleLine(true);
        etUrl.setInputType(InputType.TYPE_TEXT_VARIATION_URI);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = pad / 2;
        etUrl.setLayoutParams(lp);
        box.addView(etUrl);

        new AlertDialog.Builder(this)
                .setTitle(R.string.sub_add_custom)
                .setView(box)
                .setPositiveButton(R.string.sub_dialog_add, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        String url = text(etUrl);
                        if (url.isEmpty() || !(url.startsWith("http://") || url.startsWith("https://"))) {
                            toast(getString(R.string.sub_url_invalid));
                            return;
                        }
                        String name = text(etName);
                        if (name.isEmpty()) name = guessName(url);

                        String id = makeCustomId(url);
                        if (findById(id) != null) {
                            toast(getString(R.string.sub_already_exists));
                            return;
                        }
                        ConfigStore.Subscription s = new ConfigStore.Subscription(
                                id, name, url, ConfigStore.RULE_DIRECT);
                        subs.add(s);
                        persist();
                        refreshView();

                        List<ConfigStore.Subscription> one =
                                new ArrayList<ConfigStore.Subscription>();
                        one.add(s);
                        fetchList(one);
                    }
                })
                .setNegativeButton(R.string.sub_dialog_cancel, null)
                .show();
    }

    private String text(EditText et) {
        return et.getText() == null ? "" : et.getText().toString().trim();
    }

    private String guessName(String url) {
        int slash = url.lastIndexOf('/');
        String tail = slash >= 0 ? url.substring(slash + 1) : url;
        int dot = tail.lastIndexOf('.');
        return dot > 0 ? tail.substring(0, dot) : tail;
    }

    /** 由地址生成稳定且合法的订阅 ID。 */
    private String makeCustomId(String url) {
        String base = guessName(url).toLowerCase(Locale.US).replaceAll("[^a-z0-9_-]", "");
        if (base.isEmpty()) base = "custom";
        if (base.length() > 32) base = base.substring(0, 32);
        String id = base;
        int n = 2;
        while (findById(id) != null) {
            id = base + "-" + n++;
        }
        return id;
    }

    private ConfigStore.Subscription findById(String id) {
        for (ConfigStore.Subscription s : subs) {
            if (s.id.equals(id)) return s;
        }
        return null;
    }

    // ------------------------------------------------------------------ 刷新

    private void refreshAll() {
        if (busy) return;
        if (subs.isEmpty()) {
            toast(getString(R.string.sub_empty));
            return;
        }
        fetchList(new ArrayList<ConfigStore.Subscription>(subs));
    }

    private void refreshOne(ConfigStore.Subscription s) {
        if (busy) return;
        List<ConfigStore.Subscription> one = new ArrayList<ConfigStore.Subscription>();
        one.add(s);
        fetchList(one);
    }

    /** 后台依次下载；全部完成后统一落盘并刷新界面。 */
    private void fetchList(final List<ConfigStore.Subscription> list) {
        if (list.isEmpty()) return;
        setBusy(true);
        final StringBuilder report = new StringBuilder();
        new Thread(new Runnable() {
            @Override
            public void run() {
                for (ConfigStore.Subscription s : list) {
                    RuleSubFetcher.Result r = RuleSubFetcher.fetch(SubActivity.this, s);
                    if (r.ok) {
                        if (report.length() > 0) report.append('\n');
                        report.append(s.name).append("：")
                                .append(getString(R.string.sub_result_ok, r.kept, r.dropped));
                    } else {
                        s.error = r.error;
                        if (report.length() > 0) report.append('\n');
                        report.append(s.name).append("：")
                                .append(getString(R.string.sub_result_fail, r.error));
                    }
                }
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        setBusy(false);
                        persist();
                        refreshView();
                        new AlertDialog.Builder(SubActivity.this)
                                .setTitle(R.string.sub_result_title)
                                .setMessage(report.toString())
                                .setPositiveButton(R.string.sub_dialog_ok, null)
                                .show();
                    }
                });
            }
        }).start();
    }

    private void setBusy(boolean value) {
        busy = value;
        btnAddPreset.setEnabled(!value);
        btnAddCustom.setEnabled(!value);
        btnRefreshAll.setEnabled(!value);
    }

    // ------------------------------------------------------------------ 单条操作

    private void toggleEnabled(ConfigStore.Subscription s) {
        s.enabled = !s.enabled;
        persist();
        refreshView();
        toast(getString(s.enabled
                ? R.string.sub_enabled_toast
                : R.string.sub_disabled_toast, s.name));
    }

    private void toggleAction(ConfigStore.Subscription s) {
        s.action = ConfigStore.RULE_PROXY.equals(s.action)
                ? ConfigStore.RULE_DIRECT
                : ConfigStore.RULE_PROXY;
        persist();
        refreshView();
        toast(getString(R.string.sub_action_toast, s.name,
                ConfigStore.RULE_PROXY.equals(s.action)
                        ? getString(R.string.rule_badge_proxy)
                        : getString(R.string.rule_badge_direct)));
    }

    private void deleteSub(final ConfigStore.Subscription s) {
        new AlertDialog.Builder(this)
                .setTitle(R.string.sub_delete_title)
                .setMessage(getString(R.string.sub_delete_msg, s.name))
                .setPositiveButton(R.string.rule_delete, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        subs.remove(s);
                        ConfigStore.deleteSubFile(SubActivity.this, s.id);
                        persist();
                        refreshView();
                        toast(getString(R.string.sub_deleted, s.name));
                    }
                })
                .setNegativeButton(R.string.sub_dialog_cancel, null)
                .show();
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }

    // ------------------------------------------------------------------ 列表

    class SubAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return subs.size();
        }

        @Override
        public Object getItem(int position) {
            return subs.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            ViewHolder holder;
            if (convertView == null) {
                convertView = LayoutInflater.from(SubActivity.this)
                        .inflate(R.layout.sub_item, parent, false);
                holder = new ViewHolder();
                holder.tvAction = convertView.findViewById(R.id.tv_action);
                holder.tvName = convertView.findViewById(R.id.tv_name);
                holder.tvUrl = convertView.findViewById(R.id.tv_url);
                holder.tvStat = convertView.findViewById(R.id.tv_stat);
                holder.swEnable = convertView.findViewById(R.id.sw_enable);
                holder.tvToggleAction = convertView.findViewById(R.id.tv_toggle_action);
                holder.tvRefresh = convertView.findViewById(R.id.tv_refresh);
                holder.tvDelete = convertView.findViewById(R.id.tv_delete);
                convertView.setTag(holder);
            } else {
                holder = (ViewHolder) convertView.getTag();
            }

            final ConfigStore.Subscription s = subs.get(position);
            boolean isProxy = ConfigStore.RULE_PROXY.equals(s.action);

            holder.tvAction.setText(isProxy
                    ? getString(R.string.rule_badge_proxy)
                    : getString(R.string.rule_badge_direct));
            holder.tvAction.setBackgroundResource(isProxy
                    ? R.drawable.bg_tile_pink
                    : R.drawable.bg_tile_blue);
            holder.tvAction.setTextColor(isProxy ? 0xFFC2255C : 0xFF2F5FB3);

            holder.tvName.setText(s.name);
            holder.tvUrl.setText(s.url);
            holder.swEnable.setChecked(s.enabled);

            File f = ConfigStore.subFile(SubActivity.this, s.id);
            String stat;
            if (s.error != null && !s.error.isEmpty()) {
                stat = getString(R.string.sub_stat_error, s.error);
            } else if (!f.exists()) {
                stat = getString(R.string.sub_stat_not_downloaded);
            } else {
                stat = getString(R.string.sub_stat_ok, s.count,
                        timeFmt.format(new Date(f.lastModified())));
            }
            holder.tvStat.setText(stat);

            // 整行点击切换启用状态；行内按钮各自处理
            convertView.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (!busy) toggleEnabled(s);
                }
            });
            holder.tvToggleAction.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (!busy) toggleAction(s);
                }
            });
            holder.tvRefresh.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    refreshOne(s);
                }
            });
            holder.tvDelete.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (!busy) deleteSub(s);
                }
            });

            return convertView;
        }
    }

    static class ViewHolder {
        TextView tvAction;
        TextView tvName;
        TextView tvUrl;
        TextView tvStat;
        SwitchCompat swEnable;
        TextView tvToggleAction;
        TextView tvRefresh;
        TextView tvDelete;
    }
}

package com.zqstudio.easyxposed;

import android.app.Activity;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import com.zqstudio.easyxposed.utils.ConfigStore;

import java.util.ArrayList;
import java.util.List;

/**
 * IP/CIDR 规则配置页（A+ 第一版）。
 *
 * 规则动作：
 * - proxy  = 强制走代理（从国内直连网段表中扣除，保证进入 VPN 隧道）
 * - direct = 强制直连（加入排除路由，不进入 VPN 隧道）
 *
 * 规则持久保存，不打断当前连接；下次建立代理隧道（重连/冷启动/开机）时由
 * {@code MainHook} 从 ConfigProvider 读取并下发。
 */
public class RuleActivity extends Activity {

    private final List<String> rules = new ArrayList<String>();
    private RuleAdapter adapter;
    private TextView tvCount;
    private TextView tvEmpty;
    private EditText etCidr;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_rules);

        etCidr = findViewById(R.id.et_cidr);
        tvCount = findViewById(R.id.tv_rule_count);
        tvEmpty = findViewById(R.id.tv_rule_empty);
        ListView lvRules = findViewById(R.id.lv_rules);
        Button btnAddProxy = findViewById(R.id.btn_add_proxy);
        Button btnAddDirect = findViewById(R.id.btn_add_direct);
        Button btnClear = findViewById(R.id.btn_clear_rules);

        adapter = new RuleAdapter();
        lvRules.setAdapter(adapter);

        rules.addAll(ConfigStore.loadRules(this));
        refreshView();

        btnAddProxy.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                addRule(ConfigStore.RULE_PROXY);
            }
        });

        btnAddDirect.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                addRule(ConfigStore.RULE_DIRECT);
            }
        });

        btnClear.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (rules.isEmpty()) {
                    toast(getString(R.string.rule_already_empty));
                    return;
                }
                rules.clear();
                commit();
                toast(getString(R.string.rule_cleared));
            }
        });
    }

    /** 校验输入并添加规则；非法输入只提示，不写入配置。 */
    private void addRule(String action) {
        String input = etCidr.getText() == null ? "" : etCidr.getText().toString();
        if (input.trim().isEmpty()) {
            toast(getString(R.string.rule_input_empty));
            return;
        }

        String rule = ConfigStore.buildRule(action, input);
        if (rule == null) {
            toast(getString(R.string.rule_invalid));
            return;
        }

        // 同一 CIDR 只保留一条：动作变化时覆盖旧规则
        String cidr = ConfigStore.splitRule(rule)[1];
        List<String> kept = new ArrayList<String>();
        for (String existing : rules) {
            String[] parts = ConfigStore.splitRule(existing);
            if (parts == null) continue;
            if (parts[1].equalsIgnoreCase(cidr)) continue;
            kept.add(existing);
        }
        kept.add(rule);

        rules.clear();
        rules.addAll(kept);
        commit();
        etCidr.setText("");
        toast(getString(R.string.rule_saved));
    }

    private void removeRule(int position) {
        if (position < 0 || position >= rules.size()) return;
        rules.remove(position);
        commit();
        toast(getString(R.string.rule_deleted));
    }

    /** 保存配置；不广播、不重连，下次建立隧道时生效。 */
    private void commit() {
        ConfigStore.saveRules(this, rules);
        rules.clear();
        rules.addAll(ConfigStore.loadRules(this));
        refreshView();
    }

    private void refreshView() {
        tvCount.setText(String.valueOf(rules.size()));
        tvEmpty.setVisibility(rules.isEmpty() ? View.VISIBLE : View.GONE);
        if (adapter != null) {
            adapter.notifyDataSetChanged();
        }
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }

    class RuleAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return rules.size();
        }

        @Override
        public Object getItem(int position) {
            return rules.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(final int position, View convertView, ViewGroup parent) {
            ViewHolder holder;
            if (convertView == null) {
                convertView = LayoutInflater.from(RuleActivity.this)
                        .inflate(R.layout.rule_item, parent, false);
                holder = new ViewHolder();
                holder.tvAction = convertView.findViewById(R.id.tv_action);
                holder.tvCidr = convertView.findViewById(R.id.tv_cidr);
                holder.tvDelete = convertView.findViewById(R.id.tv_delete);
                convertView.setTag(holder);
            } else {
                holder = (ViewHolder) convertView.getTag();
            }

            final String rule = rules.get(position);
            String[] parts = ConfigStore.splitRule(rule);
            final String action = parts == null ? ConfigStore.RULE_DIRECT : parts[0];
            final String cidr = parts == null ? rule : parts[1];

            boolean isProxy = ConfigStore.RULE_PROXY.equals(action);
            holder.tvAction.setText(isProxy
                    ? getString(R.string.rule_badge_proxy)
                    : getString(R.string.rule_badge_direct));
            holder.tvAction.setBackgroundResource(isProxy
                    ? R.drawable.bg_tile_pink
                    : R.drawable.bg_tile_blue);
            // 徽章底色是浅粉/浅蓝，文字用同色系深色保证可读
            holder.tvAction.setTextColor(isProxy ? 0xFFC2255C : 0xFF2F5FB3);
            holder.tvCidr.setText(cidr);

            holder.tvDelete.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    removeRule(position);
                }
            });

            return convertView;
        }
    }

    static class ViewHolder {
        TextView tvAction;
        TextView tvCidr;
        TextView tvDelete;
    }
}

package com.example.identity.migration;

import java.util.List;

/**
 * 迁移扫描结果。
 *
 * @param scanned     扫描的账号总数
 * @param conflicts   规范化后撞键的账号组(每组 ≥2 个账号) —— 必须人工处理
 * @param unparseable 存量数据里无法按新规则解析的地址 —— 单独人工队列
 * @param drifted     已回填的规范键与按新规则重算不一致 —— 说明回填后规则或数据变过
 */
public record ConflictReport(long scanned,
                             List<ConflictGroup> conflicts,
                             List<UnparseableAccount> unparseable,
                             List<DriftedKey> drifted) {

    public record ConflictGroup(String canonicalKey, List<AccountRef> accounts) {
    }

    public record UnparseableAccount(long accountId, String emailOriginal, String reason) {
    }

    public record DriftedKey(long accountId, String emailOriginal,
                             String storedCanonical, String recomputedCanonical) {
    }

    public boolean isClean() {
        return conflicts.isEmpty() && unparseable.isEmpty() && drifted.isEmpty();
    }

    /** 导出 CSV, 供人工处理队列使用(工单系统/表格导入)。 */
    public String toCsv() {
        StringBuilder sb = new StringBuilder();
        sb.append("type,canonical_key,account_id,email_original,created_at,last_login_at,detail\n");
        for (ConflictGroup g : conflicts) {
            for (AccountRef a : g.accounts()) {
                sb.append("conflict,").append(csv(g.canonicalKey())).append(',')
                        .append(a.id()).append(',')
                        .append(csv(a.emailOriginal())).append(',')
                        .append(a.createdAt()).append(',')
                        .append(a.lastLoginAt()).append(',')
                        .append(csv(groupSummary(g))).append('\n');
            }
        }
        for (UnparseableAccount u : unparseable) {
            sb.append("unparseable,,").append(u.accountId()).append(',')
                    .append(csv(u.emailOriginal())).append(",,,")
                    .append(csv(u.reason())).append('\n');
        }
        for (DriftedKey d : drifted) {
            sb.append("drift,").append(csv(d.recomputedCanonical())).append(',')
                    .append(d.accountId()).append(',')
                    .append(csv(d.emailOriginal())).append(",,,")
                    .append(csv("stored=" + d.storedCanonical())).append('\n');
        }
        return sb.toString();
    }

    private static String groupSummary(ConflictGroup g) {
        StringBuilder s = new StringBuilder("group of " + g.accounts().size() + ":");
        for (AccountRef a : g.accounts()) {
            s.append(" #").append(a.id());
        }
        return s.toString();
    }

    private static String csv(String s) {
        if (s == null) {
            return "";
        }
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return '"' + s.replace("\"", "\"\"") + '"';
        }
        return s;
    }
}

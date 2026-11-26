package com.hrsystem.identity.migration;

import java.util.List;

/**
 * 迁移审计报告。生产环境序列化为 JSON/CSV 交付人工处理队列。
 *
 * @param totalScanned      扫描的旧记录总数
 * @param uniqueKeys        规范化后无冲突的唯一键数量（可安全直接回填的账号数）
 * @param conflictGroups    一个规范键对应多条旧记录的冲突组 —— 必须人工裁决，禁止自动合并
 * @param invalidRecords    无法通过规范化校验的旧记录 —— 人工核对原始数据
 */
public record MigrationReport(
        int totalScanned,
        int uniqueKeys,
        List<ConflictGroup> conflictGroups,
        List<InvalidRecord> invalidRecords) {

    /**
     * 同一规范键下的多个历史账号。
     * 处理原则：保留一个主账号、迁移其绑定数据，其余账号走身份核验流程，
     * 由支持团队确认是否为同一自然人后再合并或改名。
     */
    public record ConflictGroup(String canonicalKey, List<LegacyAccountRecord> members) {
    }

    /** 规范化失败的记录，带失败原因，供数据修复后重跑。 */
    public record InvalidRecord(LegacyAccountRecord record, String reason) {
    }

    public boolean needsManualReview() {
        return !conflictGroups.isEmpty() || !invalidRecords.isEmpty();
    }

    /** 可安全自动回填的记录数 = 无冲突组内成员总数。 */
    public long autoMigratableCount() {
        long inConflicts = conflictGroups.stream().mapToLong(g -> g.members().size()).sum();
        long invalid = invalidRecords.size();
        return totalScanned - inConflicts - invalid;
    }
}

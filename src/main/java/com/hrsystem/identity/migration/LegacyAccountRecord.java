package com.hrsystem.identity.migration;

/**
 * 存量账号的旧记录。迁移只读这些字段，不修改原表。
 *
 * @param legacyId      旧表主键
 * @param legacyEmail   旧表存储的邮箱（历史上可能按 locale 规则比较，写入质量参差）
 * @param displayName   展示名，报告中辅助人工判断
 */
public record LegacyAccountRecord(long legacyId, String legacyEmail, String displayName) {
}

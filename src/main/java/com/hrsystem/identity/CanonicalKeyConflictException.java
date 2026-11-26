package com.hrsystem.identity;

import java.util.List;

/**
 * 规范键冲突 —— 与数据库 unique index 违规同语义。
 * 在线注册：拒绝并提示账号已存在；迁移：记录到冲突报告转人工，绝不自动合并。
 */
public class CanonicalKeyConflictException extends Exception {

    private final String canonicalKey;
    private final List<Long> conflictingAccountIds;

    public CanonicalKeyConflictException(String canonicalKey, List<Long> conflictingAccountIds) {
        super("canonical key conflict for key [" + canonicalKey + "], accountIds="
                + conflictingAccountIds);
        this.canonicalKey = canonicalKey;
        this.conflictingAccountIds = List.copyOf(conflictingAccountIds);
    }

    public String getCanonicalKey() {
        return canonicalKey;
    }

    public List<Long> getConflictingAccountIds() {
        return conflictingAccountIds;
    }
}

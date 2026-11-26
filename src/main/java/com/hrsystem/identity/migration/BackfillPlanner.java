package com.hrsystem.identity.migration;

import com.hrsystem.identity.CanonicalEmail;
import com.hrsystem.identity.EmailCanonicalizer;
import com.hrsystem.identity.NormalizationException;

import java.util.ArrayList;
import java.util.List;

/**
 * 迁移回填的计划生成器（仍不直接写库）：
 * 在人工处理完冲突组之后，对剩余记录生成 (legacyId → canonicalKey) 计划，
 * 由 DBA 在事务中回填，并在回填完成后建唯一索引。
 */
public class BackfillPlanner {

    public record BackfillEntry(long legacyId, String originalEmail, String canonicalKey) {
    }

    /**
     * 为无冲突记录生成回填计划。调用方需先保证这些 id 不在任何冲突组中。
     *
     * @param allowedLegacyIds 人工裁决后允许自动迁移的 id 集合（为空表示不限制，
     *                         仅建议在测试环境使用）
     */
    public List<BackfillEntry> plan(Iterable<LegacyAccountRecord> records,
                                    java.util.Set<Long> allowedLegacyIds) {
        List<BackfillEntry> plan = new ArrayList<>();
        for (LegacyAccountRecord record : records) {
            if (allowedLegacyIds != null && !allowedLegacyIds.contains(record.legacyId())) {
                continue;
            }
            try {
                CanonicalEmail canonical = EmailCanonicalizer.canonicalize(record.legacyEmail());
                plan.add(new BackfillEntry(record.legacyId(),
                        canonical.originalRaw(), canonical.canonicalKey()));
            } catch (NormalizationException e) {
                // 计划阶段遇到非法记录直接跳过：它应该已经出现在审计报告的人工队列里
                continue;
            }
        }
        return List.copyOf(plan);
    }
}

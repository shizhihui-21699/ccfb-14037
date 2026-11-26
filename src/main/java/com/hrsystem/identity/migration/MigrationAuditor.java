package com.hrsystem.identity.migration;

import com.hrsystem.identity.CanonicalEmail;
import com.hrsystem.identity.EmailCanonicalizer;
import com.hrsystem.identity.NormalizationException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 存量账号迁移审计器。
 *
 * <h2>为什么必须先审计、再回填</h2>
 * 旧逻辑按 locale 相关的大小写转换比较，历史上可能已经把
 * {@code STRAßE@x.de} 与 {@code strasse@x.de}、{@code İsmail@x.tr} 与
 * {@code ismail@x.tr} 当成两个不同账号放了进来。新规范键会让它们撞在同一个
 * unique index 上——如果直接回填并加唯一约束，迁移必然中断。
 *
 * <h2>处理原则</h2>
 * <ul>
 *   <li>本类<b>只读</b>旧数据，产出 {@link MigrationReport}，不删除、不合并任何账号；</li>
 *   <li>冲突组与非法记录全部转人工：账号归属只能靠身份核验，不能靠程序猜测；</li>
 *   <li>无冲突记录才允许自动回填规范键；</li>
 *   <li>同一份规范化管线（{@link EmailCanonicalizer}）被在线注册和迁移共用，
 *       保证人工裁决后写入的键与线上新键完全一致。</li>
 * </ul>
 *
 * <h2>内存考量</h2>
 * 几十万账号按规范键分桶，Map 中只保留引用与小型键对象，可接受；
 * 超大规模（千万级）应改为数据库侧 GROUP BY 分片处理，本类的分桶逻辑可平移。
 */
public class MigrationAuditor {

    /**
     * 对全量旧记录执行干跑审计。
     *
     * @param legacyRecords 旧表全量记录（生产中以分页游标流式喂入）
     */
    public MigrationReport audit(Iterable<LegacyAccountRecord> legacyRecords) {
        // 保持插入顺序，报告输出稳定，方便人工逐组处理与 diff
        Map<String, List<LegacyAccountRecord>> buckets = new LinkedHashMap<>();
        List<MigrationReport.InvalidRecord> invalid = new ArrayList<>();
        int total = 0;

        for (LegacyAccountRecord record : legacyRecords) {
            total++;
            CanonicalEmail canonical;
            try {
                canonical = EmailCanonicalizer.canonicalize(record.legacyEmail());
            } catch (NormalizationException e) {
                invalid.add(new MigrationReport.InvalidRecord(
                        record, e.getReason().name() + ": " + e.getMessage()));
                continue;
            } catch (RuntimeException e) {
                // 任何意外都不能让整批迁移静默跳过：单条失败也要进人工队列
                invalid.add(new MigrationReport.InvalidRecord(
                        record, "UNEXPECTED: " + e.getClass().getSimpleName()));
                continue;
            }
            buckets.computeIfAbsent(canonical.canonicalKey(), k -> new ArrayList<>())
                    .add(record);
        }

        List<MigrationReport.ConflictGroup> conflicts = new ArrayList<>();
        int uniqueKeys = 0;
        for (Map.Entry<String, List<LegacyAccountRecord>> entry : buckets.entrySet()) {
            if (entry.getValue().size() > 1) {
                conflicts.add(new MigrationReport.ConflictGroup(
                        entry.getKey(), List.copyOf(entry.getValue())));
            } else {
                uniqueKeys++;
            }
        }
        return new MigrationReport(total, uniqueKeys,
                List.copyOf(conflicts), List.copyOf(invalid));
    }
}

package com.hrsystem.identity.migration;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 存量账号迁移审计：冲突组分桶、非法记录隔离、回填计划生成。
 */
class MigrationAuditorTest {

    private final MigrationAuditor auditor = new MigrationAuditor();

    private List<LegacyAccountRecord> sampleLegacyData() {
        return List.of(
                // 冲突组 1：ASCII 大小写（旧库未做统一大小写）
                new LegacyAccountRecord(1, "Admin@acme.com", "Admin"),
                new LegacyAccountRecord(2, "ADMIN@acme.com", "Admin Dup"),
                // 冲突组 2：德语 ß / ss
                new LegacyAccountRecord(3, "mitarbeiter.straße@firma.de", "Hans A"),
                new LegacyAccountRecord(4, "mitarbeiter.strasse@firma.de", "Hans B"),
                // 冲突组 3：全角/半角
                new LegacyAccountRecord(5, "ｓｏｍｃｈａｉ@example.co.th", "Somchai FW"),
                new LegacyAccountRecord(6, "somchai@example.co.th", "Somchai"),
                // 冲突组 4：组合重音两种表示
                new LegacyAccountRecord(7, "rené@example.de", "Rene NFC"),
                new LegacyAccountRecord(8, "rené@example.de", "Rene NFD"),
                // 冲突组 5：IDN 域名 Unicode/punycode 写法
                new LegacyAccountRecord(9, "info@bücher.de", "Bucher A"),
                new LegacyAccountRecord(10, "INFO@xn--bcher-kva.de", "Bucher B"),
                // 无冲突的真实土耳其用户（不会被卷入任何冲突组）
                new LegacyAccountRecord(11, "İsmail.Yılmaz@şirket.com.tr", "Ismail"),
                new LegacyAccountRecord(12, "ayşe.kaya@şirket.com.tr", "Ayse"),
                // 非法记录
                new LegacyAccountRecord(21, "bad@@example.com", "Broken At"),
                new LegacyAccountRecord(22, "ctrl\tuser@example.com", "Control"),
                new LegacyAccountRecord(23, "user@bad_domain.example", "Underscore Domain"));
    }

    @Test
    void detectsEveryCollisionGroupAndQuarantinesInvalidRecords() {
        MigrationReport report = auditor.audit(sampleLegacyData());

        assertEquals(15, report.totalScanned());
        assertEquals(5, report.conflictGroups().size(),
                "五个冲突组：大小写、ß/ss、全角、组合重音、IDN 写法");
        assertEquals(3, report.invalidRecords().size());
        assertEquals(2, report.uniqueKeys());
        assertEquals(2, report.autoMigratableCount(),
                "只有两个无冲突土耳其账号可自动回填");
        assertTrue(report.needsManualReview());

        Map<String, MigrationReport.ConflictGroup> byKey = report.conflictGroups().stream()
                .collect(Collectors.toMap(MigrationReport.ConflictGroup::canonicalKey,
                        Function.identity()));

        // 锁定关键冲突组的成员，供人工工单直接消费
        MigrationReport.ConflictGroup german = byKey.get("mitarbeiter.strasse@firma.de");
        assertNotNull(german);
        assertEquals(List.of(3L, 4L),
                german.members().stream().map(LegacyAccountRecord::legacyId).toList());

        MigrationReport.ConflictGroup idn = byKey.get("info@xn--bcher-kva.de");
        assertNotNull(idn);
        assertEquals(2, idn.members().size());
    }

    @Test
    void turkishAccountsAreNeverFlaggedAsConflicts() {
        MigrationReport report = auditor.audit(sampleLegacyData());
        List<Long> idsInConflict = report.conflictGroups().stream()
                .flatMap(g -> g.members().stream())
                .map(LegacyAccountRecord::legacyId)
                .toList();
        assertFalse(idsInConflict.contains(11L));
        assertFalse(idsInConflict.contains(12L));
    }

    @Test
    void invalidRecordsCarryReasonsForRemediation() {
        MigrationReport report = auditor.audit(sampleLegacyData());
        Map<Long, String> reasons = report.invalidRecords().stream()
                .collect(Collectors.toMap(r -> r.record().legacyId(),
                        MigrationReport.InvalidRecord::reason));
        assertTrue(reasons.get(21L).contains("TOO_MANY_AT"));
        assertTrue(reasons.get(22L).contains("ILLEGAL_CONTROL_OR_WHITESPACE"));
        assertTrue(reasons.get(23L).contains("INVALID_INTERNATIONALIZED_DOMAIN"));
    }

    @Test
    void backfillPlanExcludesConflictingAndInvalidIds() throws Exception {
        List<LegacyAccountRecord> data = sampleLegacyData();
        MigrationReport report = auditor.audit(data);

        // 人工裁决后只放行无冲突的 11、12
        var plan = new BackfillPlanner().plan(data, java.util.Set.of(11L, 12L));
        assertEquals(2, plan.size());
        assertTrue(plan.stream().allMatch(e -> e.legacyId() == 11L || e.legacyId() == 12L));
        // 计划中的键与在线注册产生的键使用同一管线
        BackfillPlanner.BackfillEntry ismail = plan.stream()
                .filter(e -> e.legacyId() == 11L).findFirst().orElseThrow();
        assertEquals(ismail.canonicalKey(),
                com.hrsystem.identity.EmailCanonicalizer
                        .lookupKey("İsmail.Yılmaz@şirket.com.tr"));
    }

    @Test
    void cleanDatasetProducesNoManualWork() {
        MigrationReport report = auditor.audit(List.of(
                new LegacyAccountRecord(1, "alice@example.com", "Alice"),
                new LegacyAccountRecord(2, "bob@example.de", "Bob")));
        assertFalse(report.needsManualReview());
        assertEquals(2, report.autoMigratableCount());
        assertTrue(report.conflictGroups().isEmpty());
        assertTrue(report.invalidRecords().isEmpty());
    }

    @Test
    void auditIsReadOnlyAndReplayable() {
        List<LegacyAccountRecord> data = sampleLegacyData();
        MigrationReport first = auditor.audit(data);
        MigrationReport second = auditor.audit(data);
        assertEquals(first.totalScanned(), second.totalScanned());
        assertEquals(first.conflictGroups().size(), second.conflictGroups().size());
        // 原始数据未被修改
        assertEquals("Admin@acme.com", data.get(0).legacyEmail());
    }
}

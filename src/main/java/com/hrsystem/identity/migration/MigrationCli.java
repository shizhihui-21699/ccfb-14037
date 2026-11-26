package com.hrsystem.identity.migration;

import com.hrsystem.identity.CanonicalEmail;
import com.hrsystem.identity.EmailCanonicalizer;
import com.hrsystem.identity.NormalizationException;

import java.util.List;

/**
 * 命令行工具：
 * <ul>
 *   <li>{@code canonicalize <email>} —— 打印单个地址的规范键（排查/验证用）；</li>
 *   <li>{@code demo} —— 用内置样例数据跑一遍迁移审计，打印冲突组与非法记录。</li>
 * </ul>
 * 生产迁移应从数据库分页读取旧记录喂给 {@link MigrationAuditor}，
 * 报告落 JSON/CSV 后进入人工工单流。
 */
public final class MigrationCli {

    private MigrationCli() {
    }

    public static void main(String[] args) {
        if (args.length == 0) {
            usage();
            return;
        }
        switch (args[0]) {
            case "canonicalize" -> {
                if (args.length < 2) {
                    usage();
                    return;
                }
                runCanonicalize(args[1]);
            }
            case "demo" -> runDemoAudit();
            default -> usage();
        }
    }

    private static void runCanonicalize(String email) {
        try {
            CanonicalEmail c = EmailCanonicalizer.canonicalize(email);
            System.out.println("original       : " + c.originalRaw());
            System.out.println("canonical key  : " + c.canonicalKey());
            System.out.println("local key      : " + c.localPartKey());
            System.out.println("domain (ascii) : " + c.domainAscii());
        } catch (NormalizationException e) {
            System.out.println("REJECTED (" + e.getReason() + "): " + e.getMessage());
            System.exit(2);
        }
    }

    private static void runDemoAudit() {
        List<LegacyAccountRecord> legacy = List.of(
                // 土耳其：历史上被 locale 相关转换错误视为同/异账号的一组
                new LegacyAccountRecord(1001, "Admin@acme.com", "Admin User"),
                new LegacyAccountRecord(1002, "admın@acme.com", "Researcher Dotless-i"),
                new LegacyAccountRecord(1003, "ADMIN@acme.com", "Admin Uppercase Duplicate"),
                // 德语：ß 折叠为 ss 后冲突
                new LegacyAccountRecord(2001, "mitarbeiter.straße@firma.de", "Hans Straße"),
                new LegacyAccountRecord(2002, "mitarbeiter.strasse@firma.de", "Hans Strasse Alt"),
                // 全角与组合重音：NFKC/NFC 收敛后冲突
                new LegacyAccountRecord(3001, "ｓｏｍｃｈａｉ@example.co.th", "Somchai FW"),
                new LegacyAccountRecord(3002, "somchai@example.co.th", "Somchai"),
                new LegacyAccountRecord(3003, "rene@example.de", "Rene NFD"),
                new LegacyAccountRecord(3004, "rené@example.de", "Rene Combining Accent"),
                // IDN 域名：同一域名的 Unicode / punycode 写法
                new LegacyAccountRecord(4001, "info@bücher.de", "Bucher Info"),
                new LegacyAccountRecord(4002, "INFO@xn--bcher-kva.de", "Bucher Info Punycode"),
                // 正常无冲突的真实土耳其用户
                new LegacyAccountRecord(5001, "İsmail.Yılmaz@şirket.com.tr", "Ismail Yilmaz"),
                new LegacyAccountRecord(5002, "ayşe.kaya@şirket.com.tr", "Ayse Kaya"),
                // 非法数据：双 @、控制符
                new LegacyAccountRecord(9001, "bad@@example.com", "Broken"),
                new LegacyAccountRecord(9002, "ctrl\tuser@example.com", "Control Char"));

        MigrationReport report = new MigrationAuditor().audit(legacy);

        System.out.println("=== migration audit report ===");
        System.out.println("total scanned      : " + report.totalScanned());
        System.out.println("unique keys        : " + report.uniqueKeys());
        System.out.println("auto-migratable    : " + report.autoMigratableCount());
        System.out.println("conflict groups    : " + report.conflictGroups().size());
        for (MigrationReport.ConflictGroup g : report.conflictGroups()) {
            System.out.println("  KEY " + g.canonicalKey());
            for (LegacyAccountRecord m : g.members()) {
                System.out.println("    - id=" + m.legacyId() + " email=" + m.legacyEmail()
                        + " name=" + m.displayName());
            }
        }
        System.out.println("invalid records    : " + report.invalidRecords().size());
        for (MigrationReport.InvalidRecord r : report.invalidRecords()) {
            System.out.println("  id=" + r.record().legacyId()
                    + " email=" + r.record().legacyEmail() + " reason=" + r.reason());
        }
        System.out.println("needs manual review: " + report.needsManualReview());
    }

    private static void usage() {
        System.out.println("usage:");
        System.out.println("  MigrationCli canonicalize <email>");
        System.out.println("  MigrationCli demo");
    }
}

package com.example.identity.migration;

import com.example.identity.Account;
import com.example.identity.EmailCanonicalizer;
import com.example.identity.InMemoryAccountRepository;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CanonicalKeyMigrationTest {

    private final EmailCanonicalizer canonicalizer = new EmailCanonicalizer();
    private final CanonicalKeyMigration migration = new CanonicalKeyMigration(canonicalizer);

    private static Account legacy(long id, String emailOriginal) {
        // 存量数据: 没有规范键
        return new Account(id, emailOriginal, null, Instant.EPOCH, null);
    }

    @Test
    void scanFindsConflictsUnparseableAndDrift() {
        InMemoryAccountRepository repo = new InMemoryAccountRepository();
        repo.save(legacy(1, "admin@example.com"));
        repo.save(legacy(2, "ADMIN@example.com"));          // 与 1 撞键
        repo.save(legacy(3, "straße@beispiel.de"));
        repo.save(legacy(4, "STRASSE@beispiel.de"));         // 与 3 撞键
        repo.save(legacy(5, "user@münchen.de"));
        repo.save(legacy(6, "not-an-email"));                // 无法解析
        repo.save(new Account(7, "user@xn--mnchen-3ya.de",   // 与 5 撞键(存量已回填过但键漂移)
                "stale-key@example.com", Instant.EPOCH, null));

        ConflictReport report = migration.scan(repo);

        assertEquals(7, report.scanned());
        assertFalse(report.isClean());

        // 冲突组: {1,2}, {3,4}, {5,7}
        assertEquals(3, report.conflicts().size());
        assertTrue(report.conflicts().stream()
                .anyMatch(g -> g.canonicalKey().equals("admin@example.com")
                        && g.accounts().size() == 2));
        assertTrue(report.conflicts().stream()
                .anyMatch(g -> g.canonicalKey().equals("strasse@beispiel.de")));
        assertTrue(report.conflicts().stream()
                .anyMatch(g -> g.canonicalKey().equals("user@xn--mnchen-3ya.de")));

        // 无法解析
        assertEquals(1, report.unparseable().size());
        assertEquals(6, report.unparseable().get(0).accountId());

        // 键漂移: 7 号存了过期键
        assertEquals(1, report.drifted().size());
        assertEquals(7, report.drifted().get(0).accountId());

        // CSV 可导出且包含关键行
        String csv = report.toCsv();
        assertTrue(csv.contains("conflict,admin@example.com,1"));
        assertTrue(csv.contains("unparseable,,6,not-an-email"));
        assertTrue(csv.contains("drift,user@xn--mnchen-3ya.de,7"));
    }

    @Test
    void cleanDataProducesCleanReport() {
        InMemoryAccountRepository repo = new InMemoryAccountRepository();
        repo.save(legacy(1, "admin@example.com"));
        repo.save(legacy(2, "kıvanç@firma.com"));
        repo.save(legacy(3, "kivanc@firma.com")); // 点 i 与无点 ı 不冲突
        repo.save(legacy(4, "user@münchen.de"));

        ConflictReport report = migration.scan(repo);
        assertTrue(report.isClean());
        assertEquals(4, report.scanned());
    }

    @Test
    void backfillWritesRealKeysAndSentinelsForConflicts() {
        InMemoryAccountRepository repo = new InMemoryAccountRepository();
        repo.save(legacy(1, "admin@example.com"));
        repo.save(legacy(2, "ADMIN@example.com")); // 与 1 冲突 → 整组哨兵
        repo.save(legacy(3, "user@münchen.de"));   // 无冲突 → 真实键
        repo.save(legacy(4, "garbage"));           // 无法解析 → 哨兵

        long written = migration.backfill(repo);
        assertEquals(4, written);

        // 冲突组内所有账号都写哨兵键, 真实键被腾空, 等人工裁决归属
        assertEquals(CanonicalKeyMigration.sentinelKey(1),
                repo.findById(1).orElseThrow().emailCanonical());
        assertEquals(CanonicalKeyMigration.sentinelKey(2),
                repo.findById(2).orElseThrow().emailCanonical());
        assertEquals("user@xn--mnchen-3ya.de",
                repo.findById(3).orElseThrow().emailCanonical());
        assertEquals(CanonicalKeyMigration.sentinelKey(4),
                repo.findById(4).orElseThrow().emailCanonical());

        // 哨兵键互不相同; 冲突键已腾空, 无任何账号能被它命中
        assertFalse(repo.findById(1).orElseThrow().emailCanonical()
                .equals(repo.findById(2).orElseThrow().emailCanonical()));
        assertTrue(repo.findByCanonicalKey("admin@example.com").isEmpty());
        assertTrue(repo.findByCanonicalKey("user@xn--mnchen-3ya.de").isPresent());
    }

    @Test
    void sentinelKeysCannotBeProducedByNormalInput() {
        // 哨兵键不含 '@', 规范化器必然拒绝, 永远不可能与真实键相等
        EmailCanonicalizer c = new EmailCanonicalizer();
        for (long id = 1; id <= 3; id++) {
            String sentinel = CanonicalKeyMigration.sentinelKey(id);
            assertFalse(sentinel.contains("@"));
            assertThrows(com.example.identity.InvalidAddressException.class,
                    () -> c.canonicalize(sentinel));
        }
    }
}

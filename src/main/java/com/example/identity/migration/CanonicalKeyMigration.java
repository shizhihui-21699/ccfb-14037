package com.example.identity.migration;

import com.example.identity.Account;
import com.example.identity.AccountRepository;
import com.example.identity.EmailCanonicalizer;
import com.example.identity.InvalidAddressException;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 存量数据迁移扫描器: 对全部账号重算规范键, 找出三类问题。
 *
 * <p>用法(回填前必须先跑, 报告清零后才能建唯一索引):
 * <ol>
 *   <li>扫描模式(本类): 只读, 键集分页流式扫全表, 几十万行在内存里按键分组无压力;
 *       输出 {@link ConflictReport}(可导 CSV)交人工处理;</li>
 *   <li>回填模式({@link #backfill}): 分批重算并写回 email_canonical;
 *       冲突组的账号<b>不</b>回填真实键, 而是写哨兵键
 *       {@code conflict#<id>@migration.invalid}, 保证唯一索引可以先建起来,
 *       同时这些账号无法被任何正常输入匹配到, 强制走人工恢复流程。</li>
 * </ol>
 *
 * <p>绝不自动合并或删除冲突账号 —— 合并策略(保留最早注册/保留最近活跃/
 * 人工核验 HR 档案)是业务决策, 由人工在工单里执行。
 */
public final class CanonicalKeyMigration {

    public static final int BATCH_SIZE = 1000;

    private final EmailCanonicalizer canonicalizer;

    public CanonicalKeyMigration(EmailCanonicalizer canonicalizer) {
        this.canonicalizer = canonicalizer;
    }

    /** 只读扫描, 产出冲突/无法解析/键漂移三类报告。 */
    public ConflictReport scan(AccountRepository repository) {
        Map<String, List<AccountRef>> byKey = new HashMap<>();
        List<ConflictReport.UnparseableAccount> unparseable = new ArrayList<>();
        List<ConflictReport.DriftedKey> drifted = new ArrayList<>();
        long scanned = 0;
        long afterId = 0;

        while (true) {
            List<Account> batch = repository.findBatchAfterId(afterId, BATCH_SIZE);
            if (batch.isEmpty()) {
                break;
            }
            for (Account a : batch) {
                scanned++;
                afterId = Math.max(afterId, a.id());
                String key;
                try {
                    key = canonicalizer.canonicalize(a.emailOriginal()).canonicalKey();
                } catch (InvalidAddressException e) {
                    unparseable.add(new ConflictReport.UnparseableAccount(
                            a.id(), a.emailOriginal(), e.getMessage()));
                    continue;
                }
                byKey.computeIfAbsent(key, k -> new ArrayList<>()).add(AccountRef.from(a));
                if (a.emailCanonical() != null && !a.emailCanonical().equals(key)) {
                    drifted.add(new ConflictReport.DriftedKey(
                            a.id(), a.emailOriginal(), a.emailCanonical(), key));
                }
            }
            if (batch.size() < BATCH_SIZE) {
                break;
            }
        }

        List<ConflictReport.ConflictGroup> conflicts = byKey.entrySet().stream()
                .filter(e -> e.getValue().size() > 1)
                .map(e -> new ConflictReport.ConflictGroup(e.getKey(), List.copyOf(e.getValue())))
                .sorted(Comparator.comparing(ConflictReport.ConflictGroup::canonicalKey))
                .toList();
        return new ConflictReport(scanned, conflicts, List.copyOf(unparseable), List.copyOf(drifted));
    }

    /**
     * 分批回填规范键。冲突组内所有账号写哨兵键(每个账号的哨兵键含自身 id, 互不相同),
     * 无冲突账号写真实规范键。返回回填条数。
     *
     * <p>调用前必须先 {@link #scan} 并确认冲突组已进入人工处理队列。
     */
    public long backfill(AccountRepository repository) {
        // 先确定冲突键集合: 这些键对应的所有账号都写哨兵键
        ConflictReport report = scan(repository);
        Map<String, Integer> conflictKeys = new HashMap<>();
        for (ConflictReport.ConflictGroup g : report.conflicts()) {
            conflictKeys.put(g.canonicalKey(), g.accounts().size());
        }

        long written = 0;
        long afterId = 0;
        while (true) {
            List<Account> batch = repository.findBatchAfterId(afterId, BATCH_SIZE);
            if (batch.isEmpty()) {
                break;
            }
            for (Account a : batch) {
                afterId = Math.max(afterId, a.id());
                String key;
                try {
                    key = canonicalizer.canonicalize(a.emailOriginal()).canonicalKey();
                } catch (InvalidAddressException e) {
                    key = sentinelKey(a.id());
                }
                if (conflictKeys.containsKey(key)) {
                    key = sentinelKey(a.id());
                }
                repository.updateCanonicalKey(a.id(), key);
                written++;
            }
            if (batch.size() < BATCH_SIZE) {
                break;
            }
        }
        return written;
    }

    /**
     * 哨兵键: 故意不含 '@', 因此 (a) 与任何真实规范键(必含 @)永不相同,
     * (b) 任何输入经规范化后也不可能得到它(缺 @ 直接拒绝) —— 冲突账号
     * 无法被登录或找回密码匹配到, 只能走人工恢复。
     */
    public static String sentinelKey(long accountId) {
        return "migration-conflict:" + accountId;
    }
}

package com.hrsystem.identity;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 账号存储。生产环境对应数据库表（DDL 见 src/main/resources/schema.sql）：
 * 唯一索引建在 {@code email_canonical_key} 上，原始写法不参与任何唯一性判断。
 *
 * <p>这里用内存 Map 演示同等语义：写入冲突时抛出 {@link CanonicalKeyConflictException}，
 * 与数据库 unique index 冲突一一对应，业务层据此拒绝注册或转入人工流程。
 */
public class AccountRepository {

    /** key = canonical key（小写、NFC、ASCII 域名） */
    private final Map<String, Account> byCanonicalKey = new ConcurrentHashMap<>();
    /** key = account id */
    private final Map<Long, Account> byId = new ConcurrentHashMap<>();

    private long idSequence = 0;

    public synchronized Account insert(String originalEmail, String displayName)
            throws NormalizationException, CanonicalKeyConflictException {
        CanonicalEmail canonical = EmailCanonicalizer.canonicalize(originalEmail);
        return insertCanonicalized(canonical, displayName);
    }

    /**
     * 迁移/批量导入入口：调用方已经持有规范化结果时直接传入，
     * 保证迁移与在线注册走同一个键计算逻辑。
     */
    public synchronized Account insertCanonicalized(CanonicalEmail canonical, String displayName)
            throws CanonicalKeyConflictException {
        Account existing = byCanonicalKey.get(canonical.canonicalKey());
        if (existing != null) {
            throw new CanonicalKeyConflictException(canonical.canonicalKey(),
                    List.of(existing.id()));
        }
        long id = ++idSequence;
        Account account = new Account(id, canonical.originalRaw(),
                canonical.canonicalKey(), displayName, java.time.Instant.now());
        byCanonicalKey.put(account.emailCanonicalKey(), account);
        byId.put(id, account);
        return account;
    }

    /** 登录/找回密码的唯一查找方式：规范键精确匹配。 */
    public Optional<Account> findByEmail(String rawEmail) throws NormalizationException {
        String key = EmailCanonicalizer.lookupKey(rawEmail);
        return Optional.ofNullable(byCanonicalKey.get(key));
    }

    public Optional<Account> findById(long id) {
        return Optional.ofNullable(byId.get(id));
    }

    public int count() {
        return byId.size();
    }

    public List<Account> findAll() {
        return List.copyOf(byId.values());
    }

    /** 仅迁移审计用：按规范键分桶，暴露存量冲突。 */
    public Map<String, List<Account>> groupByCanonicalKey() {
        Map<String, List<Account>> groups = new LinkedHashMap<>();
        for (Account account : byId.values()) {
            groups.computeIfAbsent(account.emailCanonicalKey(), k -> new java.util.ArrayList<>())
                    .add(account);
        }
        return groups;
    }
}

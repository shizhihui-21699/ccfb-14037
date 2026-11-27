package com.example.identity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

/** 测试用内存实现, 模拟"规范键精确比较 + 唯一约束"的数据库行为。 */
public class InMemoryAccountRepository implements AccountRepository {

    private final TreeMap<Long, Account> byId = new TreeMap<>();
    private final Map<String, Long> byKey = new HashMap<>();
    private long seq = 0;

    @Override
    public Optional<Account> findById(long id) {
        return Optional.ofNullable(byId.get(id));
    }

    @Override
    public Optional<Account> findByCanonicalKey(String canonicalKey) {
        Long id = byKey.get(canonicalKey);
        return id == null ? Optional.empty() : Optional.of(byId.get(id));
    }

    @Override
    public boolean existsByCanonicalKey(String canonicalKey) {
        return byKey.containsKey(canonicalKey);
    }

    @Override
    public Account save(Account account) {
        if (account.emailCanonical() != null && byKey.containsKey(account.emailCanonical())) {
            throw new IllegalStateException("duplicate canonical key: " + account.emailCanonical());
        }
        long id = account.id() == 0 ? ++seq : account.id();
        Account stored = new Account(id, account.emailOriginal(), account.emailCanonical(),
                account.createdAt() == null ? Instant.EPOCH : account.createdAt(),
                account.lastLoginAt());
        byId.put(id, stored);
        if (stored.emailCanonical() != null) {
            byKey.put(stored.emailCanonical(), id);
        }
        return stored;
    }

    @Override
    public List<Account> findBatchAfterId(long afterId, int limit) {
        List<Account> out = new ArrayList<>();
        for (Account a : byId.tailMap(afterId, false).values()) {
            if (out.size() == limit) {
                break;
            }
            out.add(a);
        }
        return out;
    }

    @Override
    public void updateCanonicalKey(long accountId, String canonicalKey) {
        Account a = byId.get(accountId);
        if (a == null) {
            throw new IllegalStateException("no account " + accountId);
        }
        if (a.emailCanonical() != null) {
            byKey.remove(a.emailCanonical());
        }
        Account updated = a.withCanonicalKey(canonicalKey);
        byId.put(accountId, updated);
        byKey.put(canonicalKey, accountId);
    }

    public int size() {
        return byId.size();
    }
}

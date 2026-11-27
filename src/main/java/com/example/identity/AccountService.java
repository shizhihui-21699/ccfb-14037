package com.example.identity;

import java.util.Optional;

/**
 * 账号标识的注册与查找逻辑。
 *
 * <p>所有入口(注册、登录、改邮箱、找回密码)都先过 {@link EmailCanonicalizer},
 * 之后只使用规范键。任何代码路径都不允许再对邮箱做 toLowerCase/equalsIgnoreCase。
 */
public final class AccountService {

    private final EmailCanonicalizer canonicalizer;
    private final AccountRepository repository;
    /** 是否启用旧土耳其语别名登录兜底(见 EmailCanonicalizer#legacyTurkicAliasKey)。 */
    private final boolean legacyTurkicAliasEnabled;

    public AccountService(EmailCanonicalizer canonicalizer,
                          AccountRepository repository,
                          boolean legacyTurkicAliasEnabled) {
        this.canonicalizer = canonicalizer;
        this.repository = repository;
        this.legacyTurkicAliasEnabled = legacyTurkicAliasEnabled;
    }

    /**
     * 注册: 同一规范键只允许存在一个账号。ß/strasse、全角/半角、组合/预组合重音、
     * IDN/punycode 写法都视为同一地址。
     */
    public Account register(String rawEmail, Account newAccountTemplate) {
        CanonicalEmail c = canonicalizer.canonicalize(rawEmail);
        if (repository.existsByCanonicalKey(c.canonicalKey())) {
            throw new EmailUnavailableException();
        }
        // 真正的防线是数据库唯一索引; 这里的 check 只为友好报错, 并发下靠约束兜底。
        return repository.save(new Account(
                newAccountTemplate.id(),
                c.original(),
                c.canonicalKey(),
                newAccountTemplate.createdAt(),
                newAccountTemplate.lastLoginAt()));
    }

    /**
     * 登录查找: 与 JVM 默认 locale 完全无关, 同一输入在任何机器上得到同一规范键,
     * 因此真实土耳其用户的登录行为在迁移前后保持一致。
     *
     * <p>主键未命中且开启了兼容开关时, 用旧土耳其语别名键兜底一次 —— 兼容历史上
     * 在 tr-TR locale 下注册、地址含 ı/İ 的存量账号。别名键永不用于判重。
     */
    public Optional<Account> findForLogin(String rawInput) {
        CanonicalEmail c;
        try {
            c = canonicalizer.canonicalize(rawInput);
        } catch (InvalidAddressException e) {
            return Optional.empty();
        }
        Optional<Account> hit = repository.findByCanonicalKey(c.canonicalKey());
        if (hit.isPresent() || !legacyTurkicAliasEnabled) {
            return hit;
        }
        return canonicalizer.legacyTurkicAliasKey(rawInput)
                .flatMap(repository::findByCanonicalKey);
    }

    /** 改邮箱: 与注册同样的判重逻辑。 */
    public Account changeEmail(long accountId, String rawEmail) {
        CanonicalEmail c = canonicalizer.canonicalize(rawEmail);
        repository.findByCanonicalKey(c.canonicalKey()).ifPresent(other -> {
            if (other.id() != accountId) {
                throw new EmailUnavailableException();
            }
        });
        Account self = repository.findById(accountId)
                .orElseThrow(() -> new IllegalStateException("account not found: " + accountId));
        repository.updateCanonicalKey(accountId, c.canonicalKey());
        return self.withCanonicalKey(c.canonicalKey());
    }
}

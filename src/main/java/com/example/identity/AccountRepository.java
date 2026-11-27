package com.example.identity;

import java.util.List;
import java.util.Optional;

/**
 * 账号存储接口。生产实现(关系库)必须保证:
 * <ul>
 *   <li>{@code email_canonical} 列上有 <b>UNIQUE</b> 约束 —— 这是防碰撞的最终防线,
 *       应用层的 existsByCanonicalKey 只是友好报错, 存在 TOCTOU 窗口;</li>
 *   <li>规范键比较使用精确(二进制)比较, 不要依赖数据库的大小写不敏感 collation
 *       (如 MySQL 的 utf8mb4_general_ci 会把 ß 与 ss 判等、把重音抹掉,
 *       必须用 utf8mb4_bin; PostgreSQL 默认 btree 唯一索引是按字节精确比较, 可用)。</li>
 * </ul>
 */
public interface AccountRepository {

    Optional<Account> findById(long id);

    Optional<Account> findByCanonicalKey(String canonicalKey);

    boolean existsByCanonicalKey(String canonicalKey);

    /** 插入账号; 违反规范键唯一约束时应抛出异常(由数据库保证)。 */
    Account save(Account account);

    /** 键集分页: 返回 id &gt; afterId 的最多 limit 条, 按 id 升序。供迁移扫描用。 */
    List<Account> findBatchAfterId(long afterId, int limit);

    /** 回填规范键(迁移用)。 */
    void updateCanonicalKey(long accountId, String canonicalKey);
}

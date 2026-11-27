package com.example.identity;

import java.time.Instant;

/**
 * 账号记录。存储模型同时保留:
 * <ul>
 *   <li>{@code emailOriginal} —— 用户登记的原始写法, 用于展示和发信;</li>
 *   <li>{@code emailCanonical} —— 规范键, 用于查找、比较和唯一性约束。</li>
 * </ul>
 */
public record Account(
        long id,
        String emailOriginal,
        String emailCanonical,
        Instant createdAt,
        Instant lastLoginAt) {

    public Account withCanonicalKey(String canonicalKey) {
        return new Account(id, emailOriginal, canonicalKey, createdAt, lastLoginAt);
    }
}

package com.hrsystem.identity;

import java.time.Instant;

/**
 * 账号记录。两列邮箱字段缺一不可：
 * <ul>
 *   <li>{@code emailOriginal} —— 用户注册时的原始写法，展示与发信（含找回密码）只用它；</li>
 *   <li>{@code emailCanonicalKey} —— 规范化键，唯一性约束与所有查找只用它。</li>
 * </ul>
 */
public record Account(
        long id,
        String emailOriginal,
        String emailCanonicalKey,
        String displayName,
        Instant createdAt) {
}

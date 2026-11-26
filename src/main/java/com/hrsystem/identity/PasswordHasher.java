package com.hrsystem.identity;

import java.util.Objects;

/**
 * 密码哈希抽象。演示用实现显然不能上生产——生产环境应使用 Argon2id/bcrypt，
 * 这里把哈希能力隔离出来，使规范化/账号逻辑与密码策略解耦。
 */
public interface PasswordHasher {

    String hash(char[] rawPassword, long accountId);

    boolean matches(char[] rawPassword, long accountId);

    /** 测试用占位实现：按账号存"哈希"。真实实现替换此记录组件即可。 */
    final class InMemory implements PasswordHasher {
        private final java.util.Map<Long, String> hashes = new java.util.concurrent.ConcurrentHashMap<>();

        @Override
        public String hash(char[] rawPassword, long accountId) {
            String h = "h$" + Integer.toHexString(Objects.hashCode(new String(rawPassword)));
            hashes.put(accountId, h);
            return h;
        }

        @Override
        public boolean matches(char[] rawPassword, long accountId) {
            String stored = hashes.get(accountId);
            return stored != null
                    && stored.equals("h$" + Integer.toHexString(Objects.hashCode(new String(rawPassword))));
        }
    }
}

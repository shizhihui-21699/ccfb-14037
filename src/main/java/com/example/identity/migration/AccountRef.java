package com.example.identity.migration;

import com.example.identity.Account;

import java.time.Instant;

/** 报告中引用账号的精简视图, 避免把整行数据拖进报告。 */
public record AccountRef(long id,
                         String emailOriginal,
                         Instant createdAt,
                         Instant lastLoginAt) {

    static AccountRef from(Account a) {
        return new AccountRef(a.id(), a.emailOriginal(), a.createdAt(), a.lastLoginAt());
    }
}

package com.example.identity;

/** 邮箱地址无法解析或不满足规范化约束时抛出。 */
public final class InvalidAddressException extends RuntimeException {
    public InvalidAddressException(String message) {
        super(message);
    }
}

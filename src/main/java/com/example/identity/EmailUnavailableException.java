package com.example.identity;

/** 注册时规范键已被占用。对用户只暴露通用文案, 不泄露已有账号信息。 */
public final class EmailUnavailableException extends RuntimeException {
    public EmailUnavailableException() {
        super("email address is not available");
    }
}

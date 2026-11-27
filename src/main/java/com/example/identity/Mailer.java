package com.example.identity;

/** 发信通道。生产实现接邮件服务商; 测试用内存实现断言收件人。 */
public interface Mailer {
    void sendPasswordReset(String toAddress, String resetToken);
}

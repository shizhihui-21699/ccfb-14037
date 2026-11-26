package com.hrsystem.identity;

/**
 * 邮件发送抽象，便于测试断言"邮件到底发给了谁"。
 */
public interface MailSender {

    void sendPasswordReset(String recipientEmail, String resetToken, String displayName);

    /** 测试用：记录最近一次发送。 */
    final class Recording implements MailSender {
        private volatile String lastRecipient;
        private volatile String lastToken;

        @Override
        public void sendPasswordReset(String recipientEmail, String resetToken, String displayName) {
            this.lastRecipient = recipientEmail;
            this.lastToken = resetToken;
        }

        public String getLastRecipient() {
            return lastRecipient;
        }

        public String getLastToken() {
            return lastToken;
        }
    }
}

package com.hrsystem.identity;

import java.util.Objects;

/**
 * 找回密码服务 —— 本次漏洞的直接修复点。
 *
 * <p>漏洞根因复盘：旧实现用 locale 相关转换查找账号，研究员的无点 i 邮箱
 * 被错误匹配到管理员账号，随后邮件却按请求中的原始地址投递，
 * 于是重置链接发到了攻击者控制的域名。
 *
 * <p>修复后的两条铁律：
 * <ol>
 *   <li>查找只走规范键（locale 无关），不同域名/不同本地部分的地址不可能撞键；</li>
 *   <li>重置邮件的收件人永远取账号记录里的 {@code emailOriginal}，
 *       绝不使用请求参数中的地址。即使未来再出现任何匹配缺陷，
 *       邮件也只会发给账号真正的主人。</li>
 * </ol>
 */
public class PasswordResetService {

    private final AccountRepository repository;
    private final MailSender mailSender;

    public PasswordResetService(AccountRepository repository, MailSender mailSender) {
        this.repository = Objects.requireNonNull(repository);
        this.mailSender = Objects.requireNonNull(mailSender);
    }

    /**
     * 请求重置密码。
     *
     * @return 实际投递的收件人（账号存储的原始邮箱）；不存在时返回 {@code null}，
     *         对外响应保持统一文案，不暴露账号是否存在
     */
    public String requestReset(String rawEmailFromRequest) {
        if (rawEmailFromRequest == null) {
            return null;
        }
        Account account;
        try {
            account = repository.findByEmail(rawEmailFromRequest).orElse(null);
        } catch (NormalizationException e) {
            return null;
        }
        if (account == null) {
            return null;
        }
        // 关键安全点：收件人来自持久化记录，而不是调用方入参。
        // 断言双保险，防止后续重构把请求参数透传进来。
        String recipient = account.emailOriginal();
        if (recipient == null || recipient.isBlank()) {
            throw new IllegalStateException(
                    "stored original email missing for account " + account.id());
        }
        String token = issueToken(account);
        mailSender.sendPasswordReset(recipient, token, account.displayName());
        return recipient;
    }

    private String issueToken(Account account) {
        // 生产实现：随机、单次有效、带过期时间、存服务端并与账号绑定。
        return "reset-token-for-account-" + account.id();
    }
}

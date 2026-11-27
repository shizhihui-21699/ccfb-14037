package com.example.identity;

/**
 * 找回密码流程 —— 本次事故的第二个 bug 在这里修。
 *
 * <p>旧实现的两处错误:
 * <ol>
 *   <li>用 locale 敏感的 toLowerCase 匹配账号, 导致攻击者构造的地址撞上管理员账号;</li>
 *   <li>把重置邮件发到了<b>请求里用户提交的原始地址</b>, 而不是账号上登记的地址 —
 *       即使匹配逻辑正确, 这也等于把重置链接发给任何能提交表单的人。</li>
 * </ol>
 *
 * <p>修复后:
 * <ul>
 *   <li>只按规范键查账号;</li>
 *   <li>邮件<b>只</b>发往账号记录里的 {@code emailOriginal}, 绝不使用请求输入;</li>
 *   <li>无论账号是否存在、地址是否合法, 对外响应完全一致(防账号枚举),
 *       并由调用方统一做速率限制。</li>
 * </ul>
 */
public final class PasswordResetService {

    private final EmailCanonicalizer canonicalizer;
    private final AccountRepository repository;
    private final ResetTokenService tokenService;
    private final Mailer mailer;

    public PasswordResetService(EmailCanonicalizer canonicalizer,
                                AccountRepository repository,
                                ResetTokenService tokenService,
                                Mailer mailer) {
        this.canonicalizer = canonicalizer;
        this.repository = repository;
        this.tokenService = tokenService;
        this.mailer = mailer;
    }

    /**
     * 处理找回密码请求。返回值恒为"已受理"语义, 不区分账号是否存在。
     */
    public void requestReset(String suppliedEmail) {
        CanonicalEmail c;
        try {
            c = canonicalizer.canonicalize(suppliedEmail);
        } catch (InvalidAddressException e) {
            return; // 静默: 与"账号不存在"走同一路径, 不泄露地址合法性
        }
        repository.findByCanonicalKey(c.canonicalKey()).ifPresent(account -> {
            String token = tokenService.createToken(account.id());
            // 关键: 收件人是账号登记的原始地址, 不是请求里的字符串。
            mailer.sendPasswordReset(account.emailOriginal(), token);
        });
    }
}

package com.hrsystem.identity;

import java.util.Objects;

/**
 * 登录服务。要点：
 * <ul>
 *   <li>查找只认 {@link EmailCanonicalizer} 产出的规范键，不做任何 locale 转换；</li>
 *   <li>规范化失败与密码失败返回同构错误，避免通过响应差异枚举有效账号；</li>
 *   <li>真实土耳其用户不受影响：其注册键与登录键由同一套 locale 无关管线产生，
 *       无论 JVM 运行在 tr_TR、de_DE 还是 en_US，结果完全一致。</li>
 * </ul>
 */
public class LoginService {

    private final AccountRepository repository;
    private final PasswordHasher passwordHasher;

    public LoginService(AccountRepository repository, PasswordHasher passwordHasher) {
        this.repository = Objects.requireNonNull(repository);
        this.passwordHasher = Objects.requireNonNull(passwordHasher);
    }

    /**
     * @return 登录成功的账号
     * @throws LoginFailedException 邮箱非法、账号不存在或密码不匹配 —— 对外统一一种错误
     */
    public Account login(String rawEmail, char[] password) throws LoginFailedException {
        if (rawEmail == null || password == null) {
            throw new LoginFailedException();
        }
        Account account;
        try {
            account = repository.findByEmail(rawEmail)
                    .orElseThrow(LoginFailedException::new);
        } catch (NormalizationException e) {
            // 非法输入与"账号不存在"返回完全相同的错误类型与语义
            throw new LoginFailedException();
        }
        if (!passwordHasher.matches(password, account.id())) {
            throw new LoginFailedException();
        }
        return account;
    }
}

package com.hrsystem.identity;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 端到端复现本次账号接管漏洞，并验证修复后的行为。
 */
class AccountTakeoverRegressionTest {

    private AccountRepository repository;
    private PasswordHasher.InMemory hasher;
    private PasswordResetService resetService;
    private MailSender.Recording mailSender;
    private LoginService loginService;

    @BeforeEach
    void setUp() throws Exception {
        repository = new AccountRepository();
        hasher = new PasswordHasher.InMemory();
        mailSender = new MailSender.Recording();
        resetService = new PasswordResetService(repository, mailSender);
        loginService = new LoginService(repository, hasher);

        // 管理员账号（点 i 写法）
        Account admin = repository.insert("Admin@acme.com", "Administrator");
        hasher.hash("admin-pass".toCharArray(), admin.id());
    }

    @Test
    void researcherDotlessIDomainCannotRegisterCollidingAccount() throws Exception {
        // 研究员用无点 ı + 自己控制的域名注册 —— 系统允许注册，
        // 因为它本来就是另一个地址；关键是它永远不可能匹配到管理员账号。
        Account attacker = repository.insert("admın@attacker.example", "Researcher");
        assertNotEquals(
                repository.findByEmail("Admin@acme.com").orElseThrow().id(),
                attacker.id());

        // 攻击尝试 1：用无点 i 地址发起找回密码，绝不能命中管理员
        String recipient = resetService.requestReset("admın@attacker.example");
        assertNotNull(recipient);
        assertEquals("admın@attacker.example", recipient);
        assertNotEquals("Admin@acme.com", recipient);
        assertEquals("admın@attacker.example", mailSender.getLastRecipient());

        // 攻击尝试 2：即使在同域名下用无点 i 拼写，也不命中管理员。
        // 用全新的 recorder 隔离上一次合法发送的状态，精确验证"不发信"。
        MailSender.Recording silentRecorder = new MailSender.Recording();
        PasswordResetService silentReset = new PasswordResetService(repository, silentRecorder);
        assertTrue(repository.findByEmail("admın@acme.com").isEmpty());
        assertNull(silentReset.requestReset("admın@acme.com"));
        assertNull(silentRecorder.getLastRecipient(),
                "账号不存在时不得发送任何邮件");
    }

    @Test
    void resetMailAlwaysGoesToStoredOriginalAddress() throws Exception {
        // 任意大小写/重音变体发起请求，只要规范键命中，
        // 收件人必须是账号存储的原始写法，而不是请求参数
        String recipient = resetService.requestReset("ADMIN@ACME.COM");
        assertEquals("Admin@acme.com", recipient);
        assertEquals("Admin@acme.com", mailSender.getLastRecipient());

        // 全角写法经 NFKC 收敛后命中同一账号，收件人仍是存储的原始地址
        String recipient2 = resetService.requestReset("ａｄｍｉｎ@acme.com");
        assertEquals("Admin@acme.com", recipient2);
    }

    @Test
    void uniqueConstraintLivesOnCanonicalKey() {
        // 大小写变体无法再次注册
        assertThrows(CanonicalKeyConflictException.class,
                () -> repository.insert("ADMIN@acme.com", "Duplicate"));
        // 全角变体同样被唯一约束拦截
        assertThrows(CanonicalKeyConflictException.class,
                () -> repository.insert("ＡＤＭＩＮ@acme.com", "Fullwidth Duplicate"));
        // 不同地址（无点 ı）不冲突
        assertDoesNotThrow(() -> repository.insert("admın@acme.com", "Distinct Dotless"));
    }

    @Test
    void loginWorksForAllEquivalentSpellingsButRejectsTurkishLookalike() {
        // 管理员用任意大小写登录都成功
        assertDoesNotThrow(() -> loginService.login("admin@acme.com", "admin-pass".toCharArray()));
        assertDoesNotThrow(() -> loginService.login("ADMIN@ACME.COM", "admin-pass".toCharArray()));

        // 无点 i 拼写不能登录管理员账号
        assertThrows(LoginFailedException.class,
                () -> loginService.login("admın@acme.com", "admin-pass".toCharArray()));
        // 错误密码与不存在账号返回同构异常（防枚举）
        assertThrows(LoginFailedException.class,
                () -> loginService.login("Admin@acme.com", "wrong".toCharArray()));
        assertThrows(LoginFailedException.class,
                () -> loginService.login("nobody@nowhere.example", "x".toCharArray()));
    }

    @Test
    void germanEszettVariantIsBlockedByUniqueConstraint() throws Exception {
        Account first = repository.insert("straße@firma.de", "Erste");
        hasher.hash("pw".toCharArray(), first.id());
        // ss 写法规范键相同，注册被拒
        assertThrows(CanonicalKeyConflictException.class,
                () -> repository.insert("STRASSE@firma.de", "Zweite"));
        // 但两种写法都能登录到同一个账号
        assertDoesNotThrow(() -> loginService.login("strasse@firma.de", "pw".toCharArray()));
        assertDoesNotThrow(() -> loginService.login("STRAßE@firma.de", "pw".toCharArray()));
    }
}

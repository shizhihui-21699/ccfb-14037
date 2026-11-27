package com.example.identity;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AccountServiceTest {

    private final EmailCanonicalizer canonicalizer = new EmailCanonicalizer();
    private InMemoryAccountRepository repo;
    private AccountService service;

    @BeforeEach
    void setUp() {
        repo = new InMemoryAccountRepository();
        service = new AccountService(canonicalizer, repo, true);
    }

    private Account registerRaw(String rawEmail) {
        return service.register(rawEmail, new Account(0, null, null, Instant.EPOCH, null));
    }

    @Test
    void duplicateRegistrationViaCaseVariantIsRejected() {
        registerRaw("admin@example.com");
        assertThrows(EmailUnavailableException.class, () -> registerRaw("ADMIN@example.com"));
        assertThrows(EmailUnavailableException.class, () -> registerRaw("Admin@Example.Com"));
        assertEquals(1, repo.size());
    }

    @Test
    void duplicateRegistrationViaUnicodeVariantsIsRejected() {
        registerRaw("straße@beispiel.de");
        assertThrows(EmailUnavailableException.class, () -> registerRaw("strasse@beispiel.de"));
        assertThrows(EmailUnavailableException.class, () -> registerRaw("STRASSE@beispiel.de"));

        registerRaw("user@münchen.de");
        assertThrows(EmailUnavailableException.class, () -> registerRaw("user@xn--mnchen-3ya.de"));

        registerRaw("admin@example.com");
        assertThrows(EmailUnavailableException.class, () -> registerRaw("ＡＤＭＩＮ＠ｅｘａｍｐｌｅ．ｃｏｍ"));
    }

    @Test
    void turkishUserLoginIsStableAcrossInputCase() {
        // 真实土耳其用户: 地址里有无点 ı
        registerRaw("kıvanç@firma.com");
        // 原样登录命中
        assertTrue(service.findForLogin("kıvanç@firma.com").isPresent());
        // 土耳其键盘上敲大写得到 ASCII "KIVANÇ": root 主键不匹配, 旧土耳其语别名兜底命中
        Optional<Account> viaAlias = service.findForLogin("KIVANÇ@firma.com");
        assertTrue(viaAlias.isPresent());
        assertEquals("kıvanç@firma.com", viaAlias.get().emailOriginal());
    }

    @Test
    void aliasFallbackCannotHijackAnotherAccount() {
        // 两个不同账号: 点 i 与无点 ı
        Account dotted = registerRaw("kivanc@firma.com");
        Account dotless = registerRaw("kıvanç@firma.com");
        // "KIVANÇ" 主键是 "kivanç@..." → 命中点 i 账号, 不会落到无点 ı 账号
        Account hit = service.findForLogin("KIVANC@firma.com").orElseThrow();
        assertEquals(dotted.id(), hit.id());
        // 无点 ı 账号只能被自己的输入命中
        Account hit2 = service.findForLogin("kıvanç@firma.com").orElseThrow();
        assertEquals(dotless.id(), hit2.id());
    }

    @Test
    void loginLookupIgnoresJvmLocale() {
        registerRaw("admin@example.com");
        java.util.Locale previous = java.util.Locale.getDefault();
        try {
            java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr-TR"));
            assertTrue(service.findForLogin("ADMIN@example.com").isPresent());
        } finally {
            java.util.Locale.setDefault(previous);
        }
    }

    @Test
    void passwordResetSendsToStoredAddressNeverToSuppliedInput() {
        Account admin = registerRaw("admin@corp.example");
        List<String> sentTo = new ArrayList<>();
        Mailer mailer = (to, token) -> sentTo.add(to);
        PasswordResetService reset = new PasswordResetService(
                canonicalizer, repo, accountId -> "token-" + accountId, mailer);

        // 攻击者提交大小写变体 + 自己控制的写法; 邮件必须只去登记地址
        reset.requestReset("ADMIN@corp.example");
        reset.requestReset("ＡＤＭＩＮ＠ｃｏｒｐ．ｅｘａｍｐｌｅ");
        assertEquals(List.of("admin@corp.example", "admin@corp.example"), sentTo);

        // 不存在的账号: 静默, 不发信不报错
        reset.requestReset("nobody@corp.example");
        reset.requestReset("not-an-email");
        assertEquals(2, sentTo.size());
        assertEquals("admin@corp.example", admin.emailOriginal());
    }
}

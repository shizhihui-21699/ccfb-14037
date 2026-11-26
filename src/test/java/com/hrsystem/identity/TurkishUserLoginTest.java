package com.hrsystem.identity;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceAccessMode;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 真实土耳其用户登录不受影响：
 * 同一套 locale 无关管线同时用于注册键与登录键，
 * 无论 JVM 部署在哪个地区，用户体验完全一致。
 */
@ResourceLock(value = Resources.LOCALE, mode = ResourceAccessMode.READ_WRITE)
class TurkishUserLoginTest {

    @Test
    void turkishUsersRegisterAndLoginUnderEveryLocale() throws Exception {
        List<String> realTurkishEmails = List.of(
                "İsmail.Yılmaz@şirket.com.tr",
                "ayşe.kaya@şirket.com.tr",
                "mehmet.çelik@şirket.com.tr",
                "burcu.öztürk@şirket.com.tr");

        Locale original = Locale.getDefault();
        try {
            // 在 tr_TR 下"注册"
            Locale.setDefault(new Locale("tr", "TR"));
            AccountRepository trRepo = new AccountRepository();
            PasswordHasher.InMemory trHasher = new PasswordHasher.InMemory();
            for (String email : realTurkishEmails) {
                Account a = trRepo.insert(email, email);
                trHasher.hash("correct-horse".toCharArray(), a.id());
            }
            String trKeys = trRepo.findAll().stream()
                    .map(Account::emailCanonicalKey)
                    .sorted()
                    .reduce("", (x, y) -> x + "|" + y);

            // 模拟服务迁移到德国/美国/日本机房后用户登录
            for (Locale loc : List.of(Locale.GERMANY, Locale.US, new Locale("ja", "JP"), Locale.ROOT)) {
                Locale.setDefault(loc);
                LoginService login = new LoginService(trRepo, trHasher);
                for (String email : realTurkishEmails) {
                    Account loggedIn = login.login(email, "correct-horse".toCharArray());
                    assertEquals(email, loggedIn.emailOriginal(),
                            "原始写法在跨 locale 登录后保持不变");
                }
                // 规范键集合逐字节不变
                String keysNow = trRepo.findAll().stream()
                        .map(Account::emailCanonicalKey)
                        .sorted()
                        .reduce("", (x, y) -> x + "|" + y);
                assertEquals(trKeys, keysNow, "stored keys must not depend on JVM locale");
            }
        } finally {
            Locale.setDefault(original);
        }
    }

    @Test
    void turkishUserCanLoginWithCaseVariantButNotWithLookalike() throws Exception {
        AccountRepository repo = new AccountRepository();
        PasswordHasher.InMemory hasher = new PasswordHasher.InMemory();
        Account ayşe = repo.insert("ayşe.kaya@şirket.com.tr", "Ayse Kaya");
        hasher.hash("pw".toCharArray(), ayşe.id());
        LoginService login = new LoginService(repo, hasher);

        // 全大写写法是同一账号（大小写折叠）
        assertDoesNotThrow(() ->
                login.login("AYŞE.KAYA@ŞIRKET.COM.TR", "pw".toCharArray()));
        // 无点 i / 带点 İ 的视觉相似拼写是不同地址，不得登录
        assertThrows(LoginFailedException.class, () ->
                login.login("aysė.kaya@şirket.com.tr", "pw".toCharArray()));
    }
}

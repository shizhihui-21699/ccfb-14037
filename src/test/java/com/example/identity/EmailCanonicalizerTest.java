package com.example.identity;

import org.junit.jupiter.api.Test;

import java.util.Locale;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EmailCanonicalizerTest {

    private final EmailCanonicalizer c = new EmailCanonicalizer();

    private String key(String raw) {
        return c.canonicalize(raw).canonicalKey();
    }

    // ---------- 基础等价 ----------

    @Test
    void asciiCaseIsFolded() {
        assertEquals("admin@example.com", key("ADMIN@Example.COM"));
        assertEquals(key("admin@example.com"), key("ADMIN@example.com"));
        assertEquals(key("admin@example.com"), key("  admin@example.com  "));
    }

    @Test
    void originalIsPreservedForSending() {
        CanonicalEmail r = c.canonicalize("  Admin.User@Example.COM ");
        assertEquals("Admin.User@Example.COM", r.original());
        assertEquals("admin.user@example.com", r.canonicalKey());
    }

    // ---------- 事故核心: 土耳其语 i ----------

    @Test
    void foldingIsIndependentOfJvmDefaultLocale() {
        String underTr;
        Locale previous = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            // 先确认旧 bug 确实存在: JDK 的 toLowerCase 在 tr 下把 I 变成无点 ı
            assertNotEquals("ADMIN".toLowerCase(), "ADMIN".toLowerCase(Locale.ROOT));
            underTr = key("ADMIN@example.com");
        } finally {
            Locale.setDefault(previous);
        }
        String underRoot = key("ADMIN@example.com");
        assertEquals(underRoot, underTr);
        assertEquals("admin@example.com", underTr);
    }

    @Test
    void dotlessAndDottedIStayDistinct() {
        // root 折叠: ı→ı, i→i —— 两个键必须不同, 这正是防冒充的关键
        assertNotEquals(key("kıvanç@firma.com"), key("kivanc@firma.com"));
        // 大写 ASCII I 在 root 折叠下是点 i: "KIVANÇ" → "kivanç" ≠ "kıvanç"
        assertEquals("kivanç@firma.com", key("KIVANÇ@firma.com"));
        // 同一输入永远得到同一键
        assertEquals("kıvanç@firma.com", key("kıvanç@firma.com"));
    }

    @Test
    void legacyTurkicAliasOnlyForLoginFallback() {
        // 老系统 tr-TR 下 "KIVANÇ".toLowerCase() = "kıvanç"; 别名键复现这个映射
        Optional<String> alias = c.legacyTurkicAliasKey("KIVANÇ@firma.com");
        assertTrue(alias.isPresent());
        assertEquals("kıvanç@firma.com", alias.get());
        // 不含 I/İ/ı 的输入不产生别名
        assertTrue(c.legacyTurkicAliasKey("admin@example.com").isEmpty());
    }

    // ---------- 德语 ß ----------

    @Test
    void germanSharpSFoldsToSS() {
        assertEquals(key("strasse@beispiel.de"), key("straße@beispiel.de"));
        assertEquals(key("strasse@beispiel.de"), key("STRASSE@beispiel.de"));
        assertEquals(key("strasse@beispiel.de"), key("STRAẞE@beispiel.de")); // 大写 ẞ U+1E9E
    }

    // ---------- 全角与组合字符 ----------

    @Test
    void fullwidthIsNormalized() {
        // 全角字母 + 全角@ + 全角句点
        assertEquals("admin@example.com", key("ＡＤＭＩＮ＠ｅｘａｍｐｌｅ．ｃｏｍ"));
    }

    @Test
    void combiningAccentsAreUnified() {
        String precomposed = "café@example.com";          // é 单码点
        String combining = "café@example.com";         // e + U+0301
        assertEquals(key(precomposed), key(combining));
    }

    // ---------- 域名: IDN / UTS #46 ----------

    @Test
    void idnDomainConvertsToALabel() {
        assertEquals("user@xn--mnchen-3ya.de", key("user@münchen.de"));
        // punycode 写法与 Unicode 写法等价
        assertEquals(key("user@münchen.de"), key("user@xn--mnchen-3ya.de"));
        assertEquals(key("user@MÜNCHEN.de"), key("user@münchen.de"));
    }

    @Test
    void domainSharpSUsesNonTransitionalUTS46() {
        // 非过渡处理: 域名里的 ß 保持为 ß, 不映射成 ss
        assertEquals("user@xn--strae-oqa.de", key("user@straße.de"));
        assertNotEquals(key("user@strasse.de"), key("user@straße.de"));
    }

    @Test
    void trailingRootDotIsIgnored() {
        assertEquals(key("user@example.com"), key("user@example.com."));
    }

    // ---------- 非法输入 ----------

    @Test
    void rejectsInvalidAddresses() {
        assertThrows(InvalidAddressException.class, () -> c.canonicalize(null));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize(""));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize("   "));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize("no-at-sign"));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize("@example.com"));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize("user@"));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize("us er@example.com"));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize("user@example.com"));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize("a".repeat(250) + "@x.co"));
        assertThrows(InvalidAddressException.class, () -> c.canonicalize("user@exa_mple..com"));
    }

    @Test
    void quotedLocalPartWithAtSignSplitsOnLastAt() {
        // "a@b"@example.com 是合法地址; 在最后一个 @ 处切分
        assertEquals("\"a@b\"@example.com", key("\"a@b\"@EXAMPLE.com"));
    }
}

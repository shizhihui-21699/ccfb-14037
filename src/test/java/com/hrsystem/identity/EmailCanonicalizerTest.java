package com.hrsystem.identity;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceAccessMode;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 规范化管线的核心属性测试，覆盖土耳其无点 i、德语 ß、全角、组合重音、
 * IDN 域名、locale 无关性与注入拒绝。
 *
 * <p>关键 Unicode 事实（由 ICU4J 75.1 实测锁定）：
 * <ul>
 *   <li>U+0131 无点 ı 本身是小写字母，全量折叠<b>不</b>映射为普通 i；</li>
 *   <li>U+0130 带点 İ 折叠为 i + U+0307（不是普通 i）；</li>
 *   <li>U+015F ş、U+0131 ı 在本地部分保持独立码位；</li>
 *   <li>ß 全量折叠为 ss（1:n 映射，JDK Locale.ROOT 的 toLowerCase 做不到）。</li>
 * </ul>
 */
@ResourceLock(value = Resources.LOCALE, mode = ResourceAccessMode.READ_WRITE)
class EmailCanonicalizerTest {

    @Test
    void plainAsciiLowercasesLocaleIndependently() throws NormalizationException {
        assertEquals("alice@example.com",
                EmailCanonicalizer.lookupKey("Alice@Example.COM"));
    }

    @Test
    void usesStandardNotTurkishFoldMappingForAsciiI() throws NormalizationException {
        // 锁死 ICU foldCase 的参数选择：标准折叠下大写 I → 普通 i（U+0069），
        // 绝不能走土耳其特例 I → 无点 ı（U+0131），否则漏洞原样复现。
        assertEquals("i@acme.com", EmailCanonicalizer.lookupKey("I@acme.com"));
        assertNotEquals("ı@acme.com", EmailCanonicalizer.lookupKey("I@acme.com"));
    }

    @Test
    void turkishDotlessIRemainsDistinctFromPlainI() throws NormalizationException {
        // 漏洞根因复盘：JDK 在 tr locale 下把大写 I 转成无点 ı，
        // 于是管理员 "I..." 与研究员 "ı..." 在旧逻辑下撞键。
        // Unicode 全量折叠不做这个 locale 特例：ı 与 i 是不同码位，规范键不同。
        String adminKey = EmailCanonicalizer.lookupKey("Admin@acme.com");
        String researcherKey = EmailCanonicalizer.lookupKey("admın@acme.com");
        assertNotEquals(adminKey, researcherKey);
        assertEquals("admin@acme.com", adminKey);
        assertEquals("admın@acme.com", researcherKey);
        // 普通 ASCII 大小写变体仍然收敛
        assertEquals(adminKey, EmailCanonicalizer.lookupKey("ADMIN@acme.com"));
    }

    @Test
    void turkishDottedCapitalIFoldsToIWithCombiningDot() throws NormalizationException {
        // İ (U+0130) → i + U+0307，不会与普通 i 账号混淆
        CanonicalEmail c = EmailCanonicalizer.canonicalize("İsmail@example.com");
        assertEquals("i̇smail@example.com", c.canonicalKey());
        assertNotEquals(
                EmailCanonicalizer.lookupKey("ismail@example.com"),
                EmailCanonicalizer.lookupKey("İsmail@example.com"));
    }

    @Test
    void canonicalKeyIsStableAcrossAllJvmLocales() throws NormalizationException {
        // 核心安全属性：无论 JVM 默认 locale 是什么，规范键必须逐字节一致。
        // 旧代码的 String.toLowerCase() 正是因为依赖默认 locale 才产生漏洞。
        List<String> inputs = List.of(
                "İsmail.Yılmaz@şirket.com.tr",
                "admın@acme.com",
                "mitarbeiter.straße@firma.de",
                "ｓｏｍｃｈａｉ@example.co.th",
                "rené@example.de");
        List<Locale> locales = List.of(
                Locale.US, Locale.GERMANY, new Locale("tr", "TR"),
                new Locale("ja", "JP"), new Locale("th", "TH"), Locale.ROOT);

        Locale original = Locale.getDefault();
        try {
            for (String input : inputs) {
                String baseline = EmailCanonicalizer.lookupKey(input);
                for (Locale loc : locales) {
                    Locale.setDefault(loc);
                    assertEquals(baseline, EmailCanonicalizer.lookupKey(input),
                            () -> "key for [" + input + "] changed under locale " + loc);
                }
            }
        } finally {
            Locale.setDefault(original);
        }
    }

    @Test
    void germanEszettFoldsToDoubleS() throws NormalizationException {
        // 全量大小写折叠是 1:n 映射：ß → ss（JDK Locale.ROOT 的 toLowerCase 做不到）
        assertEquals(
                EmailCanonicalizer.lookupKey("mitarbeiter.straße@firma.de"),
                EmailCanonicalizer.lookupKey("Mitarbeiter.Strasse@firma.de"));
        assertEquals(
                EmailCanonicalizer.lookupKey("STRASSE@firma.de"),
                EmailCanonicalizer.lookupKey("straße@firma.de"));
    }

    @Test
    void fullwidthLettersConvergeViaNfkc() throws NormalizationException {
        // 全角 ｓｏｍｃｈａｉ 与半角必须同键（NFKC 先于折叠执行）
        assertEquals(
                EmailCanonicalizer.lookupKey("somchai@example.co.th"),
                EmailCanonicalizer.lookupKey("ｓｏｍｃｈａｉ@example.co.th"));
        // 全角 ＠ 经 NFKC 变成普通 @ 后仍能被正确解析（先规范化再切分的防护）
        assertEquals(
                EmailCanonicalizer.lookupKey("somchai@example.co.th"),
                EmailCanonicalizer.lookupKey("ｓｏｍｃｈａｉ＠example.co.th"));
        // 全角点（域名标签分隔符变体）同样收敛
        assertEquals(
                EmailCanonicalizer.lookupKey("user@example.co.th"),
                EmailCanonicalizer.lookupKey("user@example．co．th"));
    }

    @Test
    void combiningAccentConvergesViaNfc() throws NormalizationException {
        // é 的两种表示：单码位 U+00E9 vs e + U+0301
        assertEquals(
                EmailCanonicalizer.lookupKey("rené@example.de"),
                EmailCanonicalizer.lookupKey("rené@example.de"));
    }

    @Test
    void internationalizedDomainGoesThroughIdna() throws NormalizationException {
        // 域名规则不同于本地部分：Unicode 域名与 punycode 写法必须同键
        assertEquals(
                EmailCanonicalizer.lookupKey("info@bücher.de"),
                EmailCanonicalizer.lookupKey("INFO@xn--bcher-kva.de"));
        CanonicalEmail canonical = EmailCanonicalizer.canonicalize("info@bücher.de");
        assertEquals("xn--bcher-kva.de", canonical.domainAscii());
        // 土耳其 IDN 域名也走 punycode
        CanonicalEmail tr = EmailCanonicalizer.canonicalize("ayşe.kaya@şirket.com.tr");
        assertEquals("xn--irket-idb.com.tr", tr.domainAscii());
        // 本地部分的非 ASCII 不做 punycode（EAI 邮箱保留 Unicode）
        assertTrue(tr.canonicalKey().startsWith("ayşe.kaya@"));
    }

    @Test
    void localPartAndDomainRulesAreNotInterchangeable() throws NormalizationException {
        // 本地部分 ä 保留 Unicode；域名 bücher 被 punycode 处理
        CanonicalEmail c = EmailCanonicalizer.canonicalize("ä@bücher.de");
        assertEquals("ä@xn--bcher-kva.de", c.canonicalKey());
    }

    @Test
    void greekFinalSigmaFoldsStably() throws NormalizationException {
        // 全量折叠把词尾 ς (U+03C2) 与词中 σ (U+03C3) 统一为 σ，
        // 大写 Σ 同样折叠为 σ，不随位置漂移。
        // 注意：重音 ά (U+03AC) 保持不变 —— 管线不做去音符映射，
        // 否则会把语义上不同的账号（如 nico/nicò）错误合并。
        assertEquals(
                EmailCanonicalizer.lookupKey("σωκράτησ@example.gr"),
                EmailCanonicalizer.lookupKey("σωκράτης@example.gr"));
        assertEquals(
                EmailCanonicalizer.lookupKey("σωκράτησ@example.gr"),
                EmailCanonicalizer.lookupKey("ΣΩΚΡΆΤΗΣ@example.gr"));
        // 重音差异仍被视为不同地址
        assertNotEquals(
                EmailCanonicalizer.lookupKey("σωκρατησ@example.gr"),
                EmailCanonicalizer.lookupKey("σωκράτησ@example.gr"));
    }

    @Test
    void originalSpellingIsPreservedForDelivery() throws NormalizationException {
        String input = "İsmail.Yılmaz@şirket.com.tr";
        CanonicalEmail c = EmailCanonicalizer.canonicalize(input);
        assertEquals(input, c.originalRaw(),
                "原始写法必须原样保留，发信与展示依赖它");
        assertNotEquals(c.originalRaw(), c.canonicalKey());
    }

    // ---------- 注入与非法输入 ----------

    @Test
    void rejectsMultipleAtAfterNfkc() {
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("a@b@example.com"));
        // 全角＠折叠后产生第二个 @，也必须拒绝（先规范化再切分的防护）
        NormalizationException ex = assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("a@b＠example.com"));
        assertEquals(NormalizationException.Reason.TOO_MANY_AT, ex.getReason());
    }

    @Test
    void rejectsControlCharactersAndWhitespace() {
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("bad\tuser@example.com"));
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("bad user@example.com"));
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("bad\nuser@example.com"));
    }

    @Test
    void rejectsMalformedAndEmptyAddresses() {
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("no-at-sign"));
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("@example.com"));
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("user@"));
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("   "));
    }

    @Test
    void rejectsQuotedLocalPartAndIllegalAsciiPunctuation() {
        // 引号本地部分显式不支持
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("\"a@b\"@example.com"));
        // 本地部分含 @ 之外的非法 ASCII 标点（分号、括号等）
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("a;b@example.com"));
    }

    @Test
    void rejectsNonAsciiPunctuationButAcceptsNonAsciiLettersAndMarks() {
        // U+00B7 中点（Po 类）NFKC 不分解，新白名单必须拒绝
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("a·b@example.com"));
        // 泰文本地部分：基字符（Lo）+ 组合元音（Mn）是合法 EAI 邮箱
        assertDoesNotThrow(() ->
                EmailCanonicalizer.canonicalize("สมชาย@example.co.th"));
        // 私用区码位拒绝
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("ab@example.com"));
    }

    @Test
    void rejectsInvalidIdnaDomain() {
        // 下划线标签违反 STD3 规则
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("user@bad_domain.example"));
        // 标签连字符位置非法
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("user@-leading.example"));
    }

    @Test
    void trimsOnlyOuterWhitespaceAndKeepsInnerRejection() {
        assertDoesNotThrow(() -> EmailCanonicalizer.canonicalize("  alice@example.com "));
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("  al ice@example.com "));
    }

    @Test
    void trimsBomAndNbspAtEndsOnly() throws NormalizationException {
        // 首尾 BOM(U+FEFF) 与 NBSP(U+00A0) 裁剪后是同一地址
        assertEquals("alice@example.com",
                EmailCanonicalizer.lookupKey("\uFEFFalice@example.com\u00A0"));
        // 内部 NBSP 仍然拒绝
        assertThrows(NormalizationException.class,
                () -> EmailCanonicalizer.canonicalize("al\u00A0ice@example.com"));
    }

    @Test
    void idempotentAndDeterministic() throws NormalizationException {
        String input = "Ａｂｃ.Ｓｔｒａßｅ@Bücher.DE";
        String key1 = EmailCanonicalizer.lookupKey(input);
        String key2 = EmailCanonicalizer.lookupKey(input);
        assertEquals(key1, key2);
        // 对规范键再次规范化结果不变（幂等是可重放迁移的前提）
        assertEquals(key1, EmailCanonicalizer.lookupKey(key1));
    }
}

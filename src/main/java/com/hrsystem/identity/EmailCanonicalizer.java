package com.hrsystem.identity;

import com.ibm.icu.text.Normalizer2;
import com.ibm.icu.lang.UCharacter;

/**
 * 邮箱账号标识的规范化与比较 —— 全系统唯一入口。
 *
 * <h2>为什么不能用 {@code String.toLowerCase()}</h2>
 * <ol>
 *   <li>{@code toLowerCase()} 不带参数时依赖 JVM 默认 locale。在 tr_TR 下
 *       {@code I → ı}（无点 i）、{@code i → İ}，与 en_US 下 {@code I → i} 完全不同；
 *       同一批数据换个部署地区就得到不同的键，这正是本次账号接管漏洞的根因。</li>
 *   <li>即使指定 {@link java.util.Locale#ROOT}，JDK 做的也只是简单（1:1）大小写映射，
 *       不会把德语 {@code ß} 折叠为 {@code ss}（Unicode 全量折叠是 1:n 映射），
 *       导致 {@code STRAßE} 与 {@code STRASSE} 被视为两个账号。</li>
 * </ol>
 *
 * <h2>规范化管线（顺序固定、与 locale 无关、确定性）</h2>
 * 本地部分：{@code NFKC → UAX#44 全量大小写折叠 → NFC}
 * <ul>
 *   <li>NFKC 先收编全角字符（{@code Ａ→A}）、兼容字符、组合序列差异；</li>
 *   <li>ICU4J {@link UCharacter#foldCase} 做 locale 无关的全量折叠
 *       （{@code ß→ss}、希腊 {@code Σ→σ}，且不含任何土耳其特例映射）；</li>
 *   <li>折叠可能产生新的组合序列（如 {@code İ(U+0130) → i + U+0307}），
 *       末尾 NFC 保证重音组合表示唯一。</li>
 * </ul>
 *
 * <h2>本地部分与域名规则不同，严禁混用</h2>
 * <ul>
 *   <li>本地部分保留 Unicode（EAI/IDN 邮箱，RFC 6531），只做折叠+规范化；</li>
 *   <li>域名走 UTS #46 IDNA 输出 punycode ASCII（见 {@link DomainNormalizer}），
 *       因为 DNS 协议只接受 ASCII 标签；</li>
 *   <li>因此 {@code ä@b.com} 与 {@code a@b.com} 是两个地址，但
 *       {@code ABC@bücher.de} 与 {@code abc@xn--bcher-kva.de} 规范键相同。</li>
 * </ul>
 *
 * <h2>结构字符必须在规范化之后重新校验</h2>
 * NFKC 会把全角 {@code ＠(U+FF20)} 变成 {@code @}、全角点变成普通点。
 * 如果先切分再规范化，注入载荷会绕过结构校验；因此本类先做 NFKC，
 * 再切分 {@code @}，再对切分结果做字符白名单校验。
 */
public final class EmailCanonicalizer {

    private static final Normalizer2 NFKC = Normalizer2.getNFKCInstance();
    private static final Normalizer2 NFC = Normalizer2.getNFCInstance();

    /** 本地部分规范键的 UTF-8 长度上限（EAI 放宽值，RFC 5321 的 64 octet 仅约束 ASCII 场景）。 */
    static final int MAX_LOCAL_OCTETS = 128;
    /** 完整规范地址的长度上限（对齐 RFC 5321 的 254 octet 约束）。 */
    static final int MAX_ADDRESS_OCTETS = 254;

    private EmailCanonicalizer() {
    }

    /**
     * 规范化一个原始邮箱。注册、登录、找回密码、数据迁移必须调用同一个方法，
     * 不允许各路径自行实现大小写转换。
     *
     * @param raw 原始输入（保留大小写与 Unicode 写法）
     * @return 含原始写法与规范键的结果；原始写法用于发信，规范键用于查找与唯一约束
     * @throws NormalizationException 输入不合法时抛出，调用方必须拒绝而不是降级比较
     */
    public static CanonicalEmail canonicalize(String raw) throws NormalizationException {
        if (raw == null) {
            throw new NormalizationException(NormalizationException.Reason.EMPTY,
                    "email is null");
        }
        // 仅去掉首尾空白（用户从邮件客户端复制时常见的尾随空格/换行），
        // 内部空白一律视为非法，绝不静默删除。
        String trimmed = trimOuterWhitespace(raw);
        if (trimmed.isEmpty()) {
            throw new NormalizationException(NormalizationException.Reason.EMPTY,
                    "email is blank");
        }
        rejectControlAndWhitespace(trimmed);

        // 1) 先 NFKC（全角→半角、兼容分解等），再处理结构
        String normalized = NFKC.normalize(trimmed);

        // 2) 结构切分：规范化后必须恰好有一个 @
        int at = indexOfAt(normalized);
        if (at < 0) {
            throw new NormalizationException(NormalizationException.Reason.MALFORMED_EMAIL,
                    "no @ after NFKC: " + masked(raw));
        }
        if (normalized.indexOf('@', at + 1) >= 0) {
            throw new NormalizationException(NormalizationException.Reason.TOO_MANY_AT,
                    "multiple @ after NFKC: " + masked(raw));
        }
        String localRaw = normalized.substring(0, at);
        String domainRaw = normalized.substring(at + 1);
        if (localRaw.isEmpty()) {
            throw new NormalizationException(NormalizationException.Reason.EMPTY_LOCAL_PART,
                    "empty local part: " + masked(raw));
        }
        if (domainRaw.isEmpty()) {
            throw new NormalizationException(NormalizationException.Reason.EMPTY_DOMAIN,
                    "empty domain: " + masked(raw));
        }

        // 3) 本地部分：全量折叠（locale 无关）→ NFC
        String localKey = NFC.normalize(UCharacter.foldCase(localRaw, true));
        rejectUnsafeLocalPart(localKey, raw);
        rejectUnassignedCodePoints(localKey);

        // 4) 域名：UTS#46 IDNA → ASCII punycode
        String domainAscii = DomainNormalizer.toAsciiCanonical(domainRaw);

        String key = localKey + "@" + domainAscii;
        checkLengths(localKey, key, raw);

        return new CanonicalEmail(raw, key, localKey, domainAscii);
    }

    /**
     * 查找/比较用的规范键。两个账号标识是否指向同一邮箱，
     * 唯一合法的判断方式是规范键 {@link String#equals}，禁止任何形式的
     * locale 相关大小写转换后比较。
     */
    public static String lookupKey(String raw) throws NormalizationException {
        return canonicalize(raw).canonicalKey();
    }

    private static int indexOfAt(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '@') {
                return i;
            }
        }
        return -1;
    }

    private static void rejectControlAndWhitespace(String s) throws NormalizationException {
        int i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            if (Character.isISOControl(cp) || Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp)) {
                throw new NormalizationException(
                        NormalizationException.Reason.ILLEGAL_CONTROL_OR_WHITESPACE,
                        "control or whitespace character U+" + Integer.toHexString(cp)
                                + " in input");
            }
            i += Character.charCount(cp);
        }
    }

    /**
     * 规范化后的本地部分只接受 RFC 5321 atext 加 ".+-_" 与非 ASCII 字母数字。
     * 引号本地部分（"abc@def"@x）显式拒绝——它在企业系统里没有正当用途，
     * 却是各种比较绕过的来源；如未来要支持，必须单独设计带引号解析的管线。
     */
    private static void rejectUnsafeLocalPart(String localKey, String original)
            throws NormalizationException {
        int i = 0;
        while (i < localKey.length()) {
            int cp = localKey.codePointAt(i);
            if (cp < 0x80) {
                // RFC 5321 atext（含点号；点的位置规则在下方单独校验）
                boolean atext = (cp >= 'a' && cp <= 'z')
                        || (cp >= '0' && cp <= '9')
                        || cp == '!' || cp == '#' || cp == '$' || cp == '%'
                        || cp == '&' || cp == '\'' || cp == '*' || cp == '+'
                        || cp == '-' || cp == '/' || cp == '=' || cp == '?'
                        || cp == '^' || cp == '_' || cp == '`' || cp == '{'
                        || cp == '}' || cp == '~' || cp == '.';
                if (!atext) {
                    throw new NormalizationException(
                            NormalizationException.Reason.ILLEGAL_CHARACTER_AFTER_NORMALIZATION,
                            "character U+" + Integer.toHexString(cp)
                                    + " not allowed in local part (quoted local parts unsupported), input="
                                    + masked(original));
                }
            } else {
                // 非 ASCII：只接受字母(L*)/数字(N*)/标记(M*)。
                // 标点(P*)、符号(S*)、分隔符(Z*)一律拒绝——本地部分的非 ASCII
                // 标点没有正当业务用途，却是视觉混淆（如 U+00B7 中点、全角符号）的来源。
                int type = Character.getType(cp);
                // Unicode General_Category 常量连续分布：
                // L* = 1..5(UPPERCASE..OTHER_LETTER)，
                // M* = 6..8(NON_SPACING_MARK..COMBINING_SPACING_MARK)，
                // N* = 9..11(DECIMAL_DIGIT_NUMBER..OTHER_NUMBER)。
                boolean letter = type >= Character.UPPERCASE_LETTER
                        && type <= Character.OTHER_LETTER;
                boolean mark = type >= Character.NON_SPACING_MARK
                        && type <= Character.COMBINING_SPACING_MARK;
                boolean number = type >= Character.DECIMAL_DIGIT_NUMBER
                        && type <= Character.OTHER_NUMBER;
                if (!(letter || number || mark)
                        || Character.isISOControl(cp)
                        || Character.isWhitespace(cp)
                        || Character.isSpaceChar(cp)) {
                    throw new NormalizationException(
                            NormalizationException.Reason.ILLEGAL_CHARACTER_AFTER_NORMALIZATION,
                            "non-ASCII character U+" + Integer.toHexString(cp)
                                    + " not allowed in local part, input=" + masked(original));
                }
            }
            i += Character.charCount(cp);
        }
        if (localKey.startsWith(".") || localKey.endsWith(".")
                || localKey.contains("..")) {
            throw new NormalizationException(
                    NormalizationException.Reason.ILLEGAL_CHARACTER_AFTER_NORMALIZATION,
                    "dot pattern illegal in local part: " + masked(original));
        }
    }

    private static void rejectUnassignedCodePoints(String s) throws NormalizationException {
        // 规范化键要长期稳定：Unicode 升级后未分配码位可能被赋予新的折叠映射，
        // 今天存进去的键明天就可能变。PRECIS 同样要求拒绝 unassigned。
        int i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            if (!UCharacter.isDefined(cp)) {
                throw new NormalizationException(
                        NormalizationException.Reason.LOCAL_PART_WITH_UNASSIGNED_CODEPOINT,
                        "unassigned code point U+" + Integer.toHexString(cp));
            }
            i += Character.charCount(cp);
        }
    }

    private static void checkLengths(String localKey, String key, String original)
            throws NormalizationException {
        int localOctets = utf8Length(localKey);
        if (localOctets > MAX_LOCAL_OCTETS) {
            throw new NormalizationException(NormalizationException.Reason.LOCAL_PART_TOO_LONG,
                    "local part " + localOctets + " octets > " + MAX_LOCAL_OCTETS
                            + ", input=" + masked(original));
        }
        int totalOctets = utf8Length(key);
        if (totalOctets > MAX_ADDRESS_OCTETS) {
            throw new NormalizationException(
                    NormalizationException.Reason.ADDRESS_TOO_LONG,
                    "address " + totalOctets + " octets > " + MAX_ADDRESS_OCTETS);
        }
    }

    private static int utf8Length(String s) {
        int count = 0;
        int i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            if (cp < 0x80) {
                count++;
            } else if (cp < 0x800) {
                count += 2;
            } else if (cp < 0x10000) {
                count += 3;
            } else {
                count += 4;
            }
            i += Character.charCount(cp);
        }
        return count;
    }

    private static String trimOuterWhitespace(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && isOuterTrimmable(s.codePointAt(start))) {
            start += Character.charCount(s.codePointAt(start));
        }
        while (end > start && isOuterTrimmable(s.codePointBefore(end))) {
            end -= Character.charCount(s.codePointBefore(end));
        }
        return s.substring(start, end);
    }

    /**
     * 仅首尾允许裁剪的空白：ASCII 空白、BOM(U+FEFF)、NBSP(U+00A0)。
     * 内部出现任何空白仍由 {@link #rejectControlAndWhitespace} 拒绝。
     */
    private static boolean isOuterTrimmable(int cp) {
        return cp == ' ' || cp == '\t' || cp == '\r' || cp == '\n'
                || cp == '\uFEFF' || cp == '\u00A0'
                || Character.isWhitespace(cp);
    }

    /** 日志/异常信息中脱敏，禁止把完整用户邮箱打进错误流。 */
    private static String masked(String raw) {
        if (raw == null || raw.length() <= 2) {
            return "***";
        }
        return raw.charAt(0) + "***" + raw.charAt(raw.length() - 1);
    }
}

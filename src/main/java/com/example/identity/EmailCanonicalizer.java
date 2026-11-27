package com.example.identity;

import com.ibm.icu.lang.UCharacter;
import com.ibm.icu.text.IDNA;
import com.ibm.icu.text.Normalizer2;

import java.util.Locale;
import java.util.Optional;

/**
 * 账号标识(邮箱)规范化器。
 *
 * <p>设计原则:
 * <ul>
 *   <li><b>与地区设置无关</b>: 全程不使用 {@code String.toLowerCase()/toUpperCase()}
 *       (无参或带 Locale 的版本都不用)。大小写折叠使用 Unicode 全折叠 (full case folding,
 *       root locale), 它在任何 JVM 默认 locale 下结果一致, 并且能把 ß→ss、ẞ→ss、İ→i̇
 *       这类"一变多"的映射处理掉 —— 这是 toLowerCase 做不到的。</li>
 *   <li><b>本地部分与域名规则分离</b>: 本地部分做 NFKC + 全折叠; 域名走 UTS #46
 *       (非过渡处理, 即 IDNA2008 兼容: ß 保持为 ß→xn--zca, 不映射成 ss) 转成
 *       A-label(punycode), 再按 ASCII 小写。</li>
 *   <li><b>先整体 NFKC 再切分</b>: 全角 ＠(U+FF20)→@、全角句点 ．→.、全角字母→ASCII,
 *       组合重音(é = e + U+0301)归一为预组合形式, 都在切分本地部分/域名之前完成。</li>
 *   <li><b>比较即相等</b>: 两个地址等价 ⟺ 规范键字符串相等。比较方不需要再做任何
 *       归一化, 数据库直接对规范键建唯一索引即可。</li>
 * </ul>
 *
 * <p>注意: 本类不做 plus-addressing(去掉 +tag)、不去 Gmail 风格的点号 —— 那是
 * 具体邮件服务商的策略, 不属于标识规范化层。如需, 在调用方加策略钩子。
 */
public final class EmailCanonicalizer {

    /** RFC 5321 路径总长度上限(含 @)。 */
    static final int MAX_ADDRESS_LENGTH = 254;
    /** RFC 5321 本地部分上限(字节)。 */
    static final int MAX_LOCAL_LENGTH = 64;
    /** 规范键入库长度上限(VARCHAR(320))。 */
    static final int MAX_CANONICAL_LENGTH = 320;

    private static final Normalizer2 NFKC = Normalizer2.getNFKCInstance();

    /**
     * UTS #46 非过渡处理(toASCII): 域名中的 ß 保持为 ß(→ xn--zca), 不映射成 ss。
     * 这是当前标准推荐(IDNA2008 兼容); 过渡处理(ß→ss)已被弃用。
     * 同时开启 Bidi / CONTEXTJ / CONTEXTO 检查, 拒绝非法的混合方向与连接符上下文。
     */
    private static final IDNA UTS46 = IDNA.getUTS46Instance(
            IDNA.NONTRANSITIONAL_TO_ASCII
                    | IDNA.CHECK_BIDI
                    | IDNA.CHECK_CONTEXTJ
                    | IDNA.CHECK_CONTEXTO);

    /**
     * 规范化一个邮箱地址。
     *
     * @throws InvalidAddressException 地址为 null、空、含空白/控制字符、缺 @、
     *         本地部分或域名为空、超长, 或域名不是合法的 UTS #46 域名
     */
    public CanonicalEmail canonicalize(String raw) {
        if (raw == null) {
            throw new InvalidAddressException("address is null");
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            throw new InvalidAddressException("address is empty");
        }
        if (trimmed.length() > MAX_ADDRESS_LENGTH) {
            throw new InvalidAddressException("address exceeds " + MAX_ADDRESS_LENGTH + " chars");
        }
        rejectWhitespaceAndControls(trimmed);

        // 1) 整体 NFKC: 全角→半角(＠→@, ．→., Ａ→A), 兼容字符归一, 组合重音归一
        String normalized = NFKC.normalize(trimmed);

        // 2) 在最后一个 @ 处切分: 本地部分允许是带引号的 "a@b" 形式
        int at = normalized.lastIndexOf('@');
        if (at < 0) {
            throw new InvalidAddressException("missing @");
        }
        String local = normalized.substring(0, at);
        String domain = normalized.substring(at + 1);
        if (local.isEmpty()) {
            throw new InvalidAddressException("empty local part");
        }
        if (domain.isEmpty()) {
            throw new InvalidAddressException("empty domain");
        }
        if (utf8Length(local) > MAX_LOCAL_LENGTH) {
            throw new InvalidAddressException("local part exceeds " + MAX_LOCAL_LENGTH + " bytes");
        }

        String canonicalLocal = canonicalizeLocal(local);
        String canonicalDomain = canonicalizeDomain(domain);

        String key = canonicalLocal + "@" + canonicalDomain;
        if (key.length() > MAX_CANONICAL_LENGTH) {
            throw new InvalidAddressException("canonical key exceeds " + MAX_CANONICAL_LENGTH + " chars");
        }
        return new CanonicalEmail(trimmed, key);
    }

    /**
     * 本地部分规范化: 与地区设置无关的 Unicode 全折叠, 再补一次 NFKC
     * (折叠可能引入新的组合序列, 如 İ→i+U+0307)。
     *
     * <p>root 折叠下: I→i, i→i, ı→ı, İ→i̇ —— 点 i 与无点 ı 保持<b>不同</b>的键。
     * 这是有意为之: 保证任何 locale 下都不会发生土耳其语大小写映射造成的误合并。
     */
    String canonicalizeLocal(String local) {
        return NFKC.normalize(UCharacter.foldCase(local, true));
    }

    /**
     * 域名规范化: 去掉根点, UTS #46 转 A-label, 再按 ASCII 小写(输出必为 ASCII,
     * 用 Locale.ROOT 只是防御性写法, 不存在 locale 敏感字符)。
     */
    String canonicalizeDomain(String domain) {
        String d = domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
        IDNA.Info info = new IDNA.Info();
        StringBuilder ascii = UTS46.nameToASCII(d, new StringBuilder(), info);
        if (info.hasErrors()) {
            throw new InvalidAddressException("invalid IDN domain: " + domain);
        }
        return ascii.toString().toLowerCase(Locale.ROOT);
    }

    /**
     * 仅供登录兼容用的"旧土耳其语别名键": 用 Turkic 折叠(I→ı, İ→i)处理本地部分。
     *
     * <p>背景: 历史系统在 tr-TR locale 下做 toLowerCase, 一批老账号的匹配行为
     * 依赖"I→ı"。切换规范后, 真实土耳其用户若把含 ı 的地址敲成大写 "KIVANÇ",
     * root 折叠会得到 "kivanç" 而匹配不上存量键 "kıvanç"。登录路径可以在主键
     * 未命中时用这个别名键兜底一次。
     *
     * <p><b>禁止</b>用于注册判重或唯一性约束 —— 唯一等价关系只有 root 折叠一种,
     * 否则就重新引入了两套键并存的混乱。
     *
     * @return 别名键; 若与主规范键相同(输入不含 I/İ/ı 相关字符)则返回 empty
     */
    public Optional<String> legacyTurkicAliasKey(String raw) {
        CanonicalEmail primary;
        try {
            primary = canonicalize(raw);
        } catch (InvalidAddressException e) {
            return Optional.empty();
        }
        String normalized = NFKC.normalize(primary.original());
        int at = normalized.lastIndexOf('@');
        String local = normalized.substring(0, at);
        String domain = normalized.substring(at + 1);
        String turkicLocal = NFKC.normalize(
                UCharacter.foldCase(local, UCharacter.FOLD_CASE_EXCLUDE_SPECIAL_I));
        String alias = turkicLocal + "@" + canonicalizeDomain(domain);
        return alias.equals(primary.canonicalKey()) ? Optional.empty() : Optional.of(alias);
    }

    private static void rejectWhitespaceAndControls(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c) || Character.isISOControl(c)) {
                throw new InvalidAddressException("whitespace/control character at index " + i);
            }
        }
    }

    private static int utf8Length(String s) {
        int bytes = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x80) {
                bytes += 1;
            } else if (c < 0x800) {
                bytes += 2;
            } else if (Character.isHighSurrogate(c)) {
                bytes += 4;
                i++; // 跳过低代理项
            } else {
                bytes += 3;
            }
        }
        return bytes;
    }
}

package com.hrsystem.identity;

import com.ibm.icu.text.IDNA;
import com.ibm.icu.text.IDNA.Info;

/**
 * 域名部分的规范化 —— 规则与邮箱本地部分完全不同，必须独立处理。
 *
 * <p>依据 UTS #46（非过渡处理，语义上对齐 IDNA2008）：
 * <ul>
 *   <li>每个标签独立做 NFKC + 大小写折叠 + punycode 编码；</li>
 *   <li>输出是 ASCII 兼容编码（xn--），DNS 查询与唯一键都用它；</li>
 *   <li>启用 STD3/RULES/BIDI/CONTEXTJ/CONTEXTO，保证输出可真实解析；
 *       连字符位置检查（LEADING_COMBINING/HYPHEN）在新版 ICU 中并入默认规则。</li>
 * </ul>
 *
 * <p>注意 1：IDNA API 是<b>按标签</b>工作的，{@code labelToASCII} 遇到点会报
 * {@code LABEL_HAS_DOT}，因此本类先统一标签分隔符、拆标签，再逐标签处理。
 *
 * <p>注意 2：绝不能用 JDK 的 {@link java.net.IDN}。它默认不做 UTS46 校验，
 * 会静默接受非法标签，且不同 JDK 版本行为有差异。
 */
final class DomainNormalizer {

    /**
     * NONTRANSITIONAL: 取消 IDNA2003 的遗留映射（例如 ß 在域名中的特例映射），
     * 与 IDNA2008 语义一致。
     */
    private static final IDNA IDNA_INSTANCE = IDNA.getUTS46Instance(
            IDNA.USE_STD3_RULES
                    | IDNA.CHECK_BIDI
                    | IDNA.CHECK_CONTEXTJ
                    | IDNA.CHECK_CONTEXTO
                    | IDNA.NONTRANSITIONAL_TO_ASCII
                    | IDNA.NONTRANSITIONAL_TO_UNICODE);

    private DomainNormalizer() {
    }

    /**
     * @param rawDomain 已切分、尚未规范化的域名（可能含全角点、非 ASCII 字母等）
     * @return ASCII 形式的规范域名，例如 "bücher.example" → "xn--bcher-kva.example"
     */
    static String toAsciiCanonical(String rawDomain) throws NormalizationException {
        // 先把 NFKC 会折叠的"点"统一：全角 ．(U+FF0E)、ideographic 。(U+3002)、
        // 半角变体 ｡(U+FF61) 统一替换为 U+002E。IDNA 本身不处理标签分隔符变体。
        String domain = unifyLabelSeparators(rawDomain);

        if (domain.isEmpty()) {
            throw new NormalizationException(
                    NormalizationException.Reason.EMPTY_DOMAIN, "empty domain");
        }
        if (domain.startsWith(".") || domain.endsWith(".")) {
            throw new NormalizationException(
                    NormalizationException.Reason.INVALID_INTERNATIONALIZED_DOMAIN,
                    "leading/trailing dot not allowed in account identifier: " + domain);
        }

        // IDNA 按标签处理：逐标签 labelToASCII，再用 ASCII 点拼回
        String[] labels = domain.split("\\.", -1);
        StringBuilder result = new StringBuilder(domain.length() + 16);
        for (int idx = 0; idx < labels.length; idx++) {
            String label = labels[idx];
            if (label.isEmpty()) {
                throw new NormalizationException(
                        NormalizationException.Reason.INVALID_INTERNATIONALIZED_DOMAIN,
                        "empty label in domain: " + domain);
            }
            if (idx > 0) {
                result.append('.');
            }
            result.append(labelToAscii(label, rawDomain));
        }

        String ascii = result.toString();
        if (utf8Length(ascii) > 253) {
            throw new NormalizationException(
                    NormalizationException.Reason.INVALID_INTERNATIONALIZED_DOMAIN,
                    "domain longer than 253 octets: " + ascii);
        }
        return ascii;
    }

    private static String labelToAscii(String label, String rawDomain)
            throws NormalizationException {
        Info info = new Info();
        StringBuilder out = new StringBuilder(label.length() + 8);
        IDNA_INSTANCE.labelToASCII(label, out, info);
        if (info.hasErrors()) {
            throw new NormalizationException(
                    NormalizationException.Reason.INVALID_INTERNATIONALIZED_DOMAIN,
                    "domain failed UTS#46 validation: " + rawDomain
                            + " errors=" + describeErrors(info.getErrors()));
        }
        String asciiLabel = out.toString();
        if (asciiLabel.length() > 63) {
            throw new NormalizationException(
                    NormalizationException.Reason.INVALID_INTERNATIONALIZED_DOMAIN,
                    "label longer than 63 octets: " + asciiLabel);
        }
        return asciiLabel;
    }

    private static String unifyLabelSeparators(String domain) {
        StringBuilder sb = new StringBuilder(domain.length());
        for (int i = 0; i < domain.length(); ) {
            int cp = domain.codePointAt(i);
            int charCount = Character.charCount(cp);
            // U+FF0E FULLWIDTH FULL STOP, U+3002 IDEOGRAPHIC FULL STOP,
            // U+FF61 HALFWIDTH IDEOGRAPHIC FULL STOP
            if (cp == 0xFF0E || cp == 0x3002 || cp == 0xFF61) {
                sb.append('.');
            } else {
                sb.appendCodePoint(cp);
            }
            i += charCount;
        }
        return sb.toString();
    }

    private static int utf8Length(String s) {
        int count = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x80) {
                count++;
            } else if (c < 0x800) {
                count += 2;
            } else {
                count += 3;
            }
        }
        return count;
    }

    private static String describeErrors(java.util.Set<IDNA.Error> errors) {
        StringBuilder sb = new StringBuilder();
        for (IDNA.Error e : errors) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(e.name());
        }
        return sb.toString();
    }
}

package com.hrsystem.identity;

/**
 * 规范化结果。
 *
 * @param originalRaw 用户提交的原始写法（NFKC 前、折叠前），用于展示与发信。
 *                    找回密码邮件必须发到这个地址，绝不使用请求参数里的地址。
 * @param canonicalKey 规范键，唯一约束与全部查找逻辑建在它上面，形如
 *                     {@code local-folded-nfc@xn--ascii-domain}
 * @param localPartKey 本地部分规范键（审计/迁移报告用）
 * @param domainAscii  UTS#46 输出的 ASCII 域名
 */
public record CanonicalEmail(
        String originalRaw,
        String canonicalKey,
        String localPartKey,
        String domainAscii) {
}

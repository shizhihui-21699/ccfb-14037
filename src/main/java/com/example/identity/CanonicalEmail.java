package com.example.identity;

/**
 * 一次规范化的结果。
 *
 * @param original     用户登记的原始写法(仅去首尾空白)。展示和发信一律用它,
 *                     因为 RFC 5321 允许本地部分大小写敏感, 发信必须按原样。
 * @param canonicalKey 规范键。查找、比较、唯一性约束一律用它, 永不用于发信。
 */
public record CanonicalEmail(String original, String canonicalKey) {
}

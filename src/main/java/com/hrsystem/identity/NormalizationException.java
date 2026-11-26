package com.hrsystem.identity;

/**
 * 输入无法被规范化为合法账号标识时抛出。
 * 调用方必须把它当作"拒绝该输入"处理，绝不能退回到任何宽松比较。
 */
public class NormalizationException extends Exception {

    public enum Reason {
        EMPTY,
        MALFORMED_EMAIL,
        TOO_MANY_AT,
        EMPTY_LOCAL_PART,
        EMPTY_DOMAIN,
        ILLEGAL_CONTROL_OR_WHITESPACE,
        ILLEGAL_CHARACTER_AFTER_NORMALIZATION,
        LOCAL_PART_TOO_LONG,
        ADDRESS_TOO_LONG,
        INVALID_INTERNATIONALIZED_DOMAIN,
        LOCAL_PART_WITH_UNASSIGNED_CODEPOINT
    }

    private final Reason reason;

    public NormalizationException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason getReason() {
        return reason;
    }
}

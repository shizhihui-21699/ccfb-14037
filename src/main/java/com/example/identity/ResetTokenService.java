package com.example.identity;

/** 重置令牌签发。生产实现: 随机令牌只存哈希、单次使用、短 TTL。 */
public interface ResetTokenService {
    String createToken(long accountId);
}

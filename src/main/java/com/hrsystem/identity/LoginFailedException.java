package com.hrsystem.identity;

/** 登录失败统一异常：不区分"账号不存在"与"密码错误"，防止账号枚举。 */
public class LoginFailedException extends Exception {
    public LoginFailedException() {
        super("login failed");
    }
}

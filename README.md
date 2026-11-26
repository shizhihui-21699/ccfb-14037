# 账号标识规范化与安全比较（HR 系统）

面向土耳其 / 德国 / 东南亚用户的 HR 系统账号标识安全重构。修复因 JVM 默认
locale 大小写转换导致的账号接管漏洞，并为几十万存量账号提供可审计的迁移方案。

## 1. 漏洞复盘

研究员注册了一个用**无点小写 i**（`ı`, U+0131）拼成的邮箱。旧代码在账号查找
时调用不带 locale 参数的 `String.toLowerCase()`，在土耳其 locale 下
`I → ı`（无点 i），于是管理员的邮箱与研究员的邮箱在比较时被视为相等；
而找回密码邮件却按请求中的原始地址投递，重置链接进了研究员控制的域名。

同类隐患还包括：

| 场景 | 旧行为 | 后果 |
|---|---|---|
| 土耳其 `I/ı/i/İ` | 转换结果随 JVM locale 变化 | 跨地区部署后键不稳定、视觉相似地址撞键 |
| 德语 `ß` | JDK 简单映射不做 `ß → ss` | `STRASSE` 与 `STRAßE` 被当成两个账号 |
| 全角字母 `Ａ` | 不做 NFKC | 全角/半角同一地址重复注册 |
| 组合重音 `e + U+0301` vs `é` | 不做 NFC | 同一重音的两种字节表示被当成两个账号 |
| IDN 域名 | 本地部分与域名混用同一规则 | Unicode/punycode 双写绕过唯一约束 |

## 2. 规范化管线（唯一入口 `EmailCanonicalizer`）

注册、登录、找回密码、数据迁移**共用同一个方法**，系统里不允许存在第二套
大小写转换逻辑。

```
原始输入
  → 仅去首尾空白，拒绝内部控制符/空白
  → NFKC（全角→半角、兼容字符收编、组合序列规整）
  → 切分 @（规范化之后才切，防全角＠注入），必须恰好一个
  → 本地部分：UAX#44 全量大小写折叠（ICU4J foldCase，locale 无关）→ NFC
  → 域名部分：UTS#46 IDNA 逐标签处理 → ASCII punycode
  → 结构/字符白名单/长度校验，非法即拒绝（不降级比较）
```

关键设计决定：

- **locale 无关**：不使用任何 `toLowerCase()`/`toUpperCase()`；ICU4J
  `UCharacter.foldCase(s, true)` 做全量折叠，结果在 tr/de/en/ja/th 等任意
  JVM locale 下逐字节一致（有测试锁定）。
- **本地部分与域名规则不同，严禁混用**：
  - 本地部分保留 Unicode（EAI 邮箱，RFC 6531），只折叠+规范化；
  - 域名走 UTS#46 非过渡 IDNA，输出 `xn--` punycode（DNS 只接受 ASCII），
    启用 STD3/BIDI/CONTEXTJ/CONTEXTO 校验，非法标签直接拒绝。
- **不去除重音**：`é` 与 `e` 是不同账号。去音符会过度合并真实账号，
  组合重音的收敛只靠 NFC（`é` 的两种字节表示同键）。
- **Unicode 事实**（ICU4J 75.1 实测并锁定在测试里）：
  `ı`(U+0131) 全量折叠后仍是 `ı`、`İ`(U+0130) 折叠为 `i + U+0307`，
  两者都不会与普通 `i` 撞键——这正是阻断无点 i 攻击的关键；
  `ß → ss`、希腊词尾 `ς → σ` 是标准 1:n 折叠。
- **拒绝未分配码位与引号本地部分**：前者保证 Unicode 版本升级后键稳定，
  后者消除引号解析差异带来的绕过面。
- **幂等**：对规范键再次规范化结果不变，迁移可安全重放。

## 3. 存储模型

两列邮箱，职责分离（DDL 见 `src/main/resources/schema.sql`）：

| 列 | 内容 | 用途 |
|---|---|---|
| `email_original` | 用户提交的原始写法 | 展示、**找回密码发信的唯一收件人来源** |
| `email_canonical_key` | 规范化管线输出 | 全部查找 + 唯一索引 |

找回密码铁律：收件人永远取账号记录里的 `email_original`，绝不使用请求参数。
即使未来再出现匹配缺陷，邮件也只会发给账号真正的主人。

## 4. 存量迁移（只审计、不自动合并）

旧库可能已存在规范化后冲突的账号。流程：

1. **干跑审计**（`MigrationAuditor`，只读）：按规范键分桶，产出
   - 冲突组（一个键对应多个历史账号）→ 人工身份核验，保留主账号、其余改名/合并；
   - 非法记录（带失败原因）→ 数据修复后重跑；
   - 无冲突账号 → 允许自动回填。
2. **回填计划**（`BackfillPlanner`）：仅为人工放行的 id 生成
   `(legacyId, original, canonicalKey)`，与在线注册走同一套键计算。
3. **DDL 切换**：先回填 + 普通索引灰度，冲突清零后再建唯一索引。
4. 真实土耳其用户不受影响：测试覆盖在 tr/de/en/ja 等 locale 下注册与登录
   键逐字节一致，且土耳其账号不会被卷入冲突组。

运行内置演示（含冲突组与非法数据样例）：

```bash
JAVA_HOME=$(/usr/libexec/java_home -v 21) gradle classes
java -cp "build/classes/java/main:$(find ~/.gradle/caches -name 'icu4j-75.1.jar' | head -1)" \
     com.hrsystem.identity.migration.MigrationCli demo
java -cp "..." com.hrsystem.identity.migration.MigrationCli canonicalize 'Straße@bücher.de'
```

## 5. 测试

```bash
JAVA_HOME=$(/usr/libexec/java_home -v 21) gradle test
```

31 个测试覆盖：locale 无关性（显式切换 6 个 locale）、无点 i/带点 İ、
`ß→ss`、全角 NFKC、组合重音 NFC、IDNA punycode、全角＠注入、
控制符/双 @/非法域名拒绝、端到端账号接管回归、唯一约束、
找回密码收件人断言、迁移冲突分桶与回填计划。

## 6. 模块布局

```
src/main/java/com/hrsystem/identity/
  EmailCanonicalizer.java        # 规范化唯一入口
  DomainNormalizer.java          # UTS#46 IDNA 逐标签处理
  CanonicalEmail.java            # original + canonicalKey 记录
  AccountRepository.java         # 唯一约束语义（生产对应 unique index）
  LoginService.java              # 统一错误，防账号枚举
  PasswordResetService.java      # 收件人只取存储的 original
  migration/                     # 审计、回填计划、CLI
src/main/resources/schema.sql    # PostgreSQL DDL
```

依赖：ICU4J 75.1（JDK 标准库不提供全量折叠与 UTS46 校验）、JUnit 5。

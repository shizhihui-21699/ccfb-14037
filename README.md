# 账号标识规范化 (account-identity)

面向土耳其、德国、东南亚客户的人力资源系统中, 账号标识(邮箱)的规范化、比较与迁移组件。

## 事故根因

旧实现有两个叠加的 bug:

1. **locale 敏感的大小写转换**: 用 `String.toLowerCase()`(跟随 JVM 默认 locale)做账号匹配。
   在 tr-TR locale 下 `"I".toLowerCase()` 得到无点 `ı`, 攻击者注册一个用无点 i 拼成的邮箱,
   就能在查找时撞上管理员的账号。
2. **找回密码发错收件人**: 重置邮件按请求里用户提交的原始地址发送, 而不是发到账号
   登记的地址 —— 即使匹配正确, 这也等于把重置链接交给任何能提交表单的人。

同类陷阱还有: 德语 `ß` 大写化后变两个字母(`SS`)、全角字母(`ＡＤＭＩＮ`)、
组合重音(`é` = `e` + U+0301 与预组合 `é` 两种写法)、国际化域名(Unicode 写法与
punycode 写法并存)。

## 修复方案

### 规范化规则 (`EmailCanonicalizer`)

| 步骤 | 规则 | 说明 |
|---|---|---|
| 1 | 去首尾空白, 拒绝内部空白/控制字符, 长度 ≤254 | 基础卫生 |
| 2 | 整体 **NFKC** | 全角→半角(`＠`→`@`、`．`→`.`、`Ａ`→`A`), 组合重音归一 |
| 3 | 在**最后一个** `@` 处切分 | 兼容带引号的本地部分 `"a@b"@domain` |
| 4 | 本地部分: **root 全折叠** + 再 NFKC | `UCharacter.foldCase(s, true)`, 与 locale 无关; `ß→ss`、`ẞ→ss`、`İ→i̇` |
| 5 | 域名: **UTS #46 非过渡处理** → A-label | `münchen.de`→`xn--mnchen-3ya.de`; 域名中的 `ß` 保持为 `ß`(IDNA2008), 不映射成 `ss` |
| 6 | 规范键 = `折叠后本地部分@punycode域名` | 比较即字符串相等 |

要点:

- **全程不用** `toLowerCase()/toUpperCase()/equalsIgnoreCase()`。大小写折叠只用
  Unicode root 全折叠, 任何 JVM 默认 locale 下结果一致。
- root 折叠下点 `i` 与无点 `ı` 是**不同**的键 —— 这是防冒充的关键: 等价关系只有一套,
  且在注册时就用唯一约束强制。
- **本地部分与域名规则不同**: 本地部分做 NFKC+折叠; 域名走 UTS #46, 两者不可混用。
- 不做 plus-addressing(去 `+tag`)、不去 Gmail 点号 —— 那是邮件服务商策略, 不属于标识层。

### 存储模型

每个账号同时存两列(见 `src/main/resources/schema.sql`):

- `email_original` — 用户登记的原始写法, **展示和发信只用它**;
- `email_canonical` — 规范键, **查找、比较、唯一约束只用它**(UNIQUE 索引)。

规范键列必须用精确比较: PostgreSQL 默认 btree 唯一索引即可; MySQL 必须
`utf8mb4_bin`(默认的 `*_ai_ci` collation 会把 `ß`/`ss`、带重音字符判等, 唯一索引会误伤)。

### 找回密码 (`PasswordResetService`)

只按规范键查账号; 邮件**只发往账号上的 `email_original`**, 永不使用请求输入;
账号不存在、地址非法、成功三种情况对外响应完全一致(防枚举), 调用方统一限流。

### 土耳其用户兼容性

- 纯 ASCII 地址(绝大多数)完全不受影响: `AHMET`/`ahmet` 在任何 locale 下折叠一致。
- 地址含无点 `ı`/`İ` 的老账号: 老系统在 tr-TR 下 `I→ı`, 用户敲大写 `KIVANÇ` 历史上能
  匹配 `kıvanç@...`。新规范下 root 折叠得到 `kivanç`, 主键不命中 —— 为此提供
  `legacyTurkicAliasKey`(Turkic 折叠)作为**登录专用**兜底(见
  `AccountService.findForLogin`, 可用开关关闭)。别名键**禁止**用于注册判重,
  唯一等价关系永远只有 root 折叠一套。

## 迁移手册(存量数据)

几十万账号里可能已存在规范化后冲突的记录, 迁移顺序:

1. **加列**(可空, 无约束): `schema.sql` 第 1 步。
2. **扫描**: `CanonicalKeyMigration.scan(repo)` 只读扫全表(键集分页, 每批 1000),
   产出 `ConflictReport`(可 `toCsv()` 导入工单系统), 三类问题:
   - `conflict` — 规范化后撞键的账号组(如 `straße@` 与 `strasse@`);
   - `unparseable` — 存量里无法按新规则解析的脏数据;
   - `drift` — 已回填键与重算不一致。
3. **人工处理冲突**: 绝不自动合并/删除。建议裁决依据: HR 档案核验身份 >
   最近活跃 > 注册时间; 被裁决出局的账号改绑新邮箱并通知用户。
4. **回填**: `backfill(repo)` 分批写规范键; 未裁决的冲突账号写**哨兵键**
   `migration-conflict:<id>`(不含 `@`, 规范化器必然拒绝, 登录/找回永远匹配不到,
   强制走人工恢复), 这样唯一索引不必等人工处理完就能建。
5. **建唯一索引**(`CREATE UNIQUE INDEX CONCURRENTLY`), 部署新代码(读写都走规范键)。
6. 冲突清零后设 `email_canonical NOT NULL`, 观察期后关闭土耳其语别名兜底。

## 范围之外(需在别的层处理)

- **同形异义字符**(西里尔 `а` vs 拉丁 `a` 等): 规范化解决不了, 如需在风控层加
  UTS #39 skeleton 检测或对混合文字域名告警。
- 邮件可达性验证、MX 检查、一次性邮箱拦截: 属注册策略, 不在标识层。

## 构建与测试

```bash
gradle build   # 编译 + 23 个单元测试(含 tr-TR locale 下复现旧 bug 的回归测试)
```

依赖: ICU4J(折叠/NFKC/UTS#46)、JUnit 5。源码兼容 Java 17。

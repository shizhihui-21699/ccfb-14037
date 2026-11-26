-- 账号标识规范化存储模型（PostgreSQL 示例，MySQL 语法等价调整即可）
--
-- 设计要点：
-- 1. email_original 保留用户原始写法，仅供展示与发信（找回密码收件人取自此列）；
-- 2. email_canonical_key 由 EmailCanonicalizer 生成，全部查找与唯一约束只认它；
-- 3. 唯一索引在回填完成、冲突人工清零之后再创建，避免历史脏数据阻塞 DDL；
-- 4. 应用层必须以 canonicalize() 的同一管线写键，数据库约束是最后一道防线。

CREATE TABLE account (
    id                     BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email_original         VARCHAR(320)  NOT NULL,
    email_canonical_key    VARCHAR(320)  NOT NULL,
    display_name           VARCHAR(200),
    created_at             TIMESTAMPTZ   NOT NULL DEFAULT now(),
    -- 迁移期间允许 NULL 的过渡写法；切换完成后改为 NOT NULL：
    -- email_canonical_key VARCHAR(320) NOT NULL
    CONSTRAINT chk_email_parts_nonempty CHECK (
        email_original <> '' AND email_canonical_key <> ''
    )
);

-- 回填阶段先建普通索引（不阻断重复值写入），用于验证与灰度查找：
CREATE INDEX idx_account_canonical_key ON account (email_canonical_key);

-- 人工处理完全部冲突组、非法记录之后，替换为唯一索引：
-- DROP INDEX idx_account_canonical_key;
-- CREATE UNIQUE INDEX uq_account_canonical_key ON account (email_canonical_key);

-- 原始邮箱不建唯一索引：它只是展示/投递地址，同一自然人的大小写/重音写法
-- 在规范键上已经收敛，原始列允许历史多版本共存（迁移完成后新注册不会再产生）。

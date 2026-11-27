-- =============================================================
-- 账号标识规范化迁移 DDL (PostgreSQL 方言; MySQL 见文件末注释)
-- =============================================================

-- 1) 加列: 原始写法 + 规范键。先全部可空, 不加唯一约束。
--    email_original 若已有等价列(用户登记原样)则复用, 不必新增。
ALTER TABLE account ADD COLUMN email_original  TEXT;
ALTER TABLE account ADD COLUMN email_canonical VARCHAR(320);

-- 2) 回填由 CanonicalKeyMigration.backfill 分批执行(键集分页, 每批 1000)。
--    冲突账号写入哨兵键 'conflict#<id>@migration.invalid', 保证下一步的唯一索引能建上,
--    同时这些账号无法被任何正常登录输入匹配, 强制走人工恢复。

-- 3) 报告清零(conflict/unparseable/drift 全部人工处理完)后, 建唯一索引。
--    规范键已在应用层完成折叠与归一, 这里需要精确比较, 不能依赖 collation。
CREATE UNIQUE INDEX CONCURRENTLY uq_account_email_canonical
    ON account (email_canonical);

-- 4) 切换读写: 新代码所有查找走 email_canonical, 写入同时写两列。
--    观察期结束后可将 email_canonical 设为 NOT NULL。
-- ALTER TABLE account ALTER COLUMN email_canonical SET NOT NULL;

-- -------------------------------------------------------------
-- MySQL 8 注意:
--   * 列类型用 VARCHAR(320) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin。
--     默认的 utf8mb4_0900_ai_ci / general_ci 是大小写与重音不敏感的,
--     会把 ß 与 ss、é 与 e 判等 —— 唯一索引建在这种 collation 上
--     会误报冲突, 也会漏掉真正该拦的冲突。规范键列必须 _bin。
--   * 不支持 CONCURRENTLY, 用 ALGORITHM=INPLACE, LOCK=NONE 的在线 DDL。
-- -------------------------------------------------------------

use tenon_shield::sql::{Dialect, check_read_only};

const ALL: [Dialect; 3] = [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite];

#[test]
fn a_data_modifying_cte_is_blocked() {
    for sql in [
        "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
        "with d as (delete from users returning *) select * from d;",
        "WITH a AS (SELECT 1), d AS (UPDATE users SET admin = true RETURNING *) SELECT * FROM d",
        "WITH d AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM d",
        "SELECT * FROM (WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d) x",
        "WITH o AS (WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d) SELECT * FROM o",
    ] {
        assert!(check_read_only(sql, Dialect::Postgres).is_err(), "{sql}");
    }
}

#[test]
fn writes_stacked_queries_and_file_access_are_blocked() {
    for (sql, dialect) in [
        ("SELECT 1; DROP TABLE users", Dialect::Postgres),
        ("SELECT 1; SELECT 2", Dialect::Postgres),
        ("DELETE FROM users", Dialect::Postgres),
        ("DROP TABLE users", Dialect::Sqlite),
        ("ALTER TABLE users ADD c int", Dialect::Mysql),
        ("COPY users TO '/tmp/x'", Dialect::Postgres),
        ("SELECT * INTO backup FROM users", Dialect::Postgres),
        ("SELECT * FROM users FOR UPDATE", Dialect::Postgres),
        ("SELECT * FROM users INTO OUTFILE '/tmp/x'", Dialect::Mysql),
        ("SELECT * INTO DUMPFILE '/tmp/x' FROM users", Dialect::Mysql),
        ("SELECT 1 /*! INTO OUTFILE '/tmp/x' */", Dialect::Mysql),
        ("SELECT 1 --1; DELETE FROM users", Dialect::Mysql),
        ("EXPLAIN ANALYZE DELETE FROM users", Dialect::Postgres),
        ("SELECT pg_read_file('/etc/passwd')", Dialect::Postgres),
        (
            "SELECT pg_catalog.pg_terminate_backend(1)",
            Dialect::Postgres,
        ),
        (
            "SELECT * FROM dblink('c', 'DELETE FROM users') AS t(a int)",
            Dialect::Postgres,
        ),
        ("SELECT load_file('/etc/passwd')", Dialect::Mysql),
        ("PRAGMA writable_schema = 1", Dialect::Sqlite),
        ("ATTACH DATABASE '/tmp/x' AS y", Dialect::Sqlite),
        ("", Dialect::Postgres),
        ("this is not sql", Dialect::Postgres),
    ] {
        assert!(check_read_only(sql, dialect).is_err(), "{sql}");
    }
}

#[test]
fn ordinary_reads_are_allowed() {
    for dialect in ALL {
        for sql in [
            "SELECT * FROM users WHERE name = 'DELETE; DROP' -- delete later",
            "SELECT count(*) FROM orders GROUP BY day ORDER BY day;",
            "WITH recent AS (SELECT * FROM orders) SELECT * FROM recent",
            "SELECT 1 UNION SELECT 2",
        ] {
            check_read_only(sql, dialect).unwrap_or_else(|e| panic!("{dialect:?} {sql}: {e}"));
        }
    }
    check_read_only("EXPLAIN SELECT * FROM users", Dialect::Postgres).unwrap();
    check_read_only("SHOW TABLES", Dialect::Mysql).unwrap();
}

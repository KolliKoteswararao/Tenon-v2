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

// Audit H8: the guard used to deny-list functions, so anything unlisted passed.
#[test]
fn only_allowlisted_functions_may_be_called() {
    for sql in [
        "SELECT pg_read_file_anything('/etc/passwd')",
        "SELECT lo_get(12345)",
        "SELECT lo_from_bytea(0, 'x')",
        "SELECT dblink_connect('host=evil')",
        "SELECT http_get('http://evil.example')",
        "SELECT * FROM ts_stat('SELECT to_tsvector(secret) FROM keys')",
        "SELECT table_to_xml('users', true, true, '')",
        "SELECT database_to_xml(true, true, '')",
        "SELECT current_setting('data_directory')",
        "SELECT pg_stat_get_activity(1)",
        "SELECT my_side_effect_function()",
        "SELECT evil.count(1)",
        "SELECT \"COUNT\"(1)",
        "SELECT * FROM run_maintenance()",
        "SELECT 1 WHERE EXISTS (SELECT purge_all())",
    ] {
        assert!(check_read_only(sql, Dialect::Postgres).is_err(), "{sql}");
    }
}

#[test]
fn unicode_escaped_identifiers_are_refused() {
    for sql in [
        r#"SELECT U&"\0070g_sleep"(10)"#,
        r#"SELECT u&"d\0061ta" FROM t"#,
        r"SELECT U&'\0041'",
    ] {
        assert!(check_read_only(sql, Dialect::Postgres).is_err(), "{sql}");
    }
}

#[test]
fn everyday_analytics_functions_are_allowed() {
    let postgres = "SELECT date_trunc('day', created_at) AS d, count(*), sum(total), avg(total), \
        min(total), max(total), coalesce(nullif(lower(trim(name)), ''), upper('x')), \
        substring(name from 1 for 3), length(name), extract(epoch from now()), \
        cast(total AS text), jsonb_extract_path(meta, 'a'), jsonb_extract_path_text(meta, 'b'), \
        pg_catalog.count(1), round(avg(total), 2) FROM orders GROUP BY 1, name, total, meta";
    check_read_only(postgres, Dialect::Postgres).unwrap();
    for dialect in ALL {
        check_read_only(
            "SELECT count(*), sum(a), avg(a), min(a), max(a), coalesce(a, 0), lower(b) FROM t",
            dialect,
        )
        .unwrap_or_else(|e| panic!("{dialect:?}: {e}"));
    }
}

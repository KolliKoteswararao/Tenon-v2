mod common;

use common::{MCP_TS, lines, scan, silent};
use tenon_scanner::lex::{Lang, mask, mask_with};

/// Masking must never move anything: same length, same newlines.
fn code(lang: Lang, source: &str) -> String {
    let masked = mask(source, lang);
    for view in [&masked.code, &masked.no_comments] {
        assert_eq!(view.len(), source.len(), "length changed");
        let newlines = |s: &str| s.match_indices('\n').map(|(i, _)| i).collect::<Vec<_>>();
        assert_eq!(newlines(view), newlines(source), "lines moved");
    }
    masked.code
}

#[test]
fn js_blanks_comments_strings_and_regex_literals() {
    let src = "// eval(a)\n/* eval(b)\n eval(c) */\nconst s = \"eval(d)\", t = 'eval(e)';\nconst r = /\\beval\\s*\\(/g;\neval(real);\n";
    let out = code(Lang::Js, src);
    assert_eq!(out.matches("eval").count(), 1, "{out}");
    assert!(out.lines().nth(5).unwrap().contains("eval(real)"));
}

#[test]
fn js_keeps_template_interpolation_as_code() {
    let out = code(
        Lang::Js,
        "run(`ls ${eval(x)} {eval(y)} ${ {a:`${b}`}.a } eval(z)`);",
    );
    assert_eq!(out.matches("eval").count(), 1, "{out}");
    assert!(out.contains("eval(x)") && out.contains('b'));
}

#[test]
fn js_regex_with_slash_in_class_and_after_return() {
    let out = code(Lang::Js, "return /[/]eval(/.test(x) && y;");
    assert!(!out.contains("eval"), "{out}");
    assert!(out.contains(".test(x) && y"));
}

#[test]
fn js_division_and_jsx_are_not_regex_literals() {
    let src = "const a = total / count; eval(x) / 2;\nreturn <a></a>; eval(y); <br /> ; eval(z) // eval(no)";
    let out = code(Lang::Js, src);
    assert_eq!(out.matches("eval").count(), 3, "{out}");
}

#[test]
fn js_unterminated_quote_in_jsx_text_does_not_swallow_code() {
    let out = code(Lang::Js, "<p>Don't</p>; eval(x)");
    assert!(out.contains("eval(x)"), "{out}");
}

#[test]
fn no_comments_view_keeps_strings() {
    let masked = mask(
        "const u = 'http://a.example'; // http://b.example\n",
        Lang::Js,
    );
    assert!(masked.no_comments.contains("http://a.example"));
    assert!(!masked.no_comments.contains("b.example"));
}

#[test]
fn python_comments_strings_docstrings_and_fstrings() {
    let src = "# eval(a)\n\"\"\"\neval(b)\n\"\"\"\ns = 'eval(c)'\nr = rb\"eval(d)\"\nf = f\"x {eval(e)} {{eval(f)}}\"\ny = 7 // 2; eval(g)\n";
    let out = code(Lang::Python, src);
    assert_eq!(out.matches("eval").count(), 2, "{out}");
    assert!(out.contains("eval(e)") && out.contains("eval(g)"));
}

#[test]
fn go_raw_strings_and_runes() {
    let out = code(
        Lang::Go,
        "a := `exec.Command(x)`\nb := '\"'; exec.Command(y)\n",
    );
    assert_eq!(out.matches("exec.Command").count(), 1, "{out}");
}

#[test]
fn rust_raw_strings_lifetimes_and_nested_comments() {
    let src = "/* a /* Command::new */ Command::new */\nfn f<'a>(x: &'a str) { let c = '\"'; let s = r#\"Command::new(\"#; Command::new(x); }\n";
    let out = code(Lang::Rust, src);
    assert_eq!(out.matches("Command::new").count(), 1, "{out}");
}

#[test]
fn multibyte_text_is_masked_without_moving_offsets() {
    let out = code(Lang::Js, "const s = \"héllo — 🚀\"; // né\neval(x)");
    assert!(out.ends_with("eval(x)"));
}

/// C3: prose in JSX is not JavaScript, so nothing in it may open a string or a
/// comment that swallows the `{...}` expression beside it.
#[test]
fn jsx_prose_cannot_hide_an_expression() {
    for body in [
        "<p>don't {eval(a.code)} can't</p>",
        "<p>Note: 'quoted {eval(a.code)}'</p>",
        "<p>see http://x {eval(a.code)}</p>",
        "<p>/* {eval(a.code)} */</p>",
        "<>a ` {eval(a.code)} ` b</>",
        "<div title=\"it's\" {...a}><br />don't {eval(a.code)} can't</div>",
        "0 + <p>don't {eval(a.code)} can't</p>",
        "[...<p>don't {eval(a.code)} can't</p>]",
        "<a icon=<b />>don't {eval(a.code)} can't</a>",
        "<a t=/* c */'x'>don't {eval(a.code)} can't</a>",
        "<a t // c\n=\n'x'>don't {eval(a.code)} can't</a>",
        "<ul>{a.list.map((x) => <li key={x}>it's {eval(x)}, isn't it</li>)}</ul>",
    ] {
        let source = format!("{MCP_TS}export const V = (a: any) => ({body});\n");
        for path in ["src/v.tsx", "src/v.jsx", "src/v.js"] {
            let report = scan(&[(path, &source)]);
            assert_eq!(lines(&report, "TENON-EXEC-01").len(), 1, "{path}: {body}");
            assert!(matches!(report.grade.as_str(), "D" | "F"), "{body}");
        }
    }
}

/// Reading JSX must not stop real strings and comments from being blanked.
#[test]
fn jsx_files_still_blank_strings_and_comments() {
    for body in [
        "const s = 'eval(a)'; // eval(b)",
        "const v = <a title=\"eval(c)\" /* eval(d) */>{'eval(e)'}{/* eval(f) */}</a>;",
        "const id = <T,>(x: T) => x; const s = 'eval(g)';",
        "const g = <T extends object>(x: T) => x; const s = 'eval(h)';",
        "if (i<n && m > 'eval(i)') {} // eval(j)",
        "const v = <p>text</p>; const s = 'eval(k)';",
    ] {
        let source = format!("{MCP_TS}{body}\n");
        silent("TENON-EXEC-01", "src/v.tsx", &source);
    }
}

/// H9: what only looks like a tag is lexed again as JavaScript, which must not
/// multiply with nesting or rescan the file from every `<`.
#[test]
fn hostile_jsx_lexes_in_linear_time() {
    let nested = format!("x = {}{};", "<a b={".repeat(60), "} !>".repeat(60));
    let generics = "x = <a<".repeat(100_000);
    for source in [nested, generics] {
        let start = std::time::Instant::now();
        mask_with(&source, Lang::Js, true);
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }
}

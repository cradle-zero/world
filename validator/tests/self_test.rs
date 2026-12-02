//! The validator must accept a minimal good Construct and reject every known bad shape,
//! maintaining 100% 13-section parity with `cz_engine::vm`.

use cz_validator::check;

fn module(text: &str) -> Vec<u8> {
    wat::parse_str(text).expect("test module parses")
}

fn push_leb_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn append_custom_section(wasm: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    push_leb_u32(&mut payload, u32::try_from(name.len()).expect("len"));
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(data);

    let mut out = wasm.to_vec();
    out.push(0x00); // Section 0 (Custom)
    push_leb_u32(&mut out, u32::try_from(payload.len()).expect("len"));
    out.extend_from_slice(&payload);
    out
}

const GOOD: &str = r#"(module
  (import "cz_v1" "cz_v1_draw_joules" (func (param i64) (result i64)))
  (memory (export "memory") 1 1)
  (func (export "cz_tick") (drop (call 0 (i64.const 1000)))))"#;

#[test]
fn accepts_a_minimal_construct() {
    assert_eq!(check(&module(GOOD), 1), Ok(()));
}

#[test]
fn accepts_llvm_stack_pointer_global_zero_and_exported_mutable_globals() {
    let wat_src = r#"(module
      (memory (export "memory") 1 2)
      (global (mut i32) (i32.const 16384))
      (global (export "state") (mut i64) (i64.const 0))
      (func (export "cz_tick")))"#;
    assert_eq!(check(&module(wat_src), 2), Ok(()));
}

fn rejects(text: &str, needle: &str) {
    let issues = check(&module(text), 2).expect_err("module must be rejected");
    assert!(
        issues.iter().any(|issue| issue.contains(needle)),
        "expected an issue containing {needle:?}, got {issues:?}"
    );
}

#[test]
fn rejects_floats() {
    rejects(
        r#"(module (func (export "cz_tick") (drop (f64.const 1.5))))"#,
        "feature set",
    );
}

#[test]
fn rejects_simd() {
    rejects(
        r#"(module (func (export "cz_tick") (drop (v128.const i64x2 0 0))))"#,
        "feature set",
    );
}

#[test]
fn rejects_atomics() {
    rejects(
        r#"(module (memory (export "memory") 1 1 shared) (func (export "cz_tick") (drop (i32.atomic.load (i32.const 0)))))"#,
        "feature set",
    );
}

#[test]
fn rejects_foreign_imports() {
    rejects(
        r#"(module (import "env" "fetch" (func)) (func (export "cz_tick")))"#,
        "is not cz_v1",
    );
}

#[test]
fn rejects_unknown_host_calls() {
    rejects(
        r#"(module (import "cz_v1" "cz_v1_mint_joules" (func (param i64))) (func (export "cz_tick")))"#,
        "not a v1 host call",
    );
}

#[test]
fn rejects_duplicate_imports() {
    rejects(
        r#"(module
          (import "cz_v1" "cz_v1_sense" (func (param i32) (result i64)))
          (import "cz_v1" "cz_v1_sense" (func (param i32) (result i64)))
          (func (export "cz_tick")))"#,
        "duplicate import",
    );
}

#[test]
fn rejects_wrong_signatures() {
    rejects(
        r#"(module (import "cz_v1" "cz_v1_sense" (func (param i64) (result i64))) (func (export "cz_tick")))"#,
        "wrong signature",
    );
}

#[test]
fn rejects_memory_over_the_cap() {
    rejects(
        r#"(module (memory (export "memory") 1 3) (func (export "cz_tick")))"#,
        "memory maximum",
    );
    rejects(
        r#"(module (memory (export "memory") 1) (func (export "cz_tick")))"#,
        "declare a maximum",
    );
}

#[test]
fn vector_10_rejects_memory_over_the_manifest_limit() {
    let issues = check(
        &module(r#"(module (memory (export "memory") 1 2) (func (export "cz_tick")))"#),
        1,
    )
    .expect_err("manifest says one page");
    assert!(issues.iter().any(|issue| issue.contains("limit is 1")));
}

#[test]
fn requires_cz_tick() {
    rejects(
        r#"(module (func (export "run")))"#,
        "missing export cz_tick",
    );
}

#[test]
fn rejects_start_functions() {
    rejects(
        r#"(module (func $s) (start $s) (func (export "cz_tick")))"#,
        "start functions",
    );
}

#[test]
fn vector_8_rejects_custom_section_unconditionally() {
    let with_custom = append_custom_section(&module(GOOD), "x", &[1]);
    let issues = check(&with_custom, 1).expect_err("1-byte custom section must fail");
    assert!(
        issues.iter().any(|issue| issue.contains("402")),
        "expected 402 custom section issue, got {issues:?}"
    );
}

#[test]
fn vector_9_rejects_129_local_functions() {
    let mut wat_src = String::from("(module\n");
    for _ in 0..128 {
        wat_src.push_str("  (func)\n");
    }
    wat_src.push_str("  (func (export \"cz_tick\"))\n)");
    rejects(&wat_src, "limit is 128");
}

#[test]
fn vector_9_rejects_257_function_locals() {
    let mut wat_src = String::from("(module (func (export \"cz_tick\")");
    for _ in 0..257 {
        wat_src.push_str(" (local i32)");
    }
    wat_src.push_str("))");
    rejects(&wat_src, "limit is 256");
}

#[test]
fn vector_9_rejects_2049_total_locals() {
    let mut wat_src = String::from("(module\n");
    for _ in 0..8 {
        wat_src.push_str("  (func");
        for _ in 0..256 {
            wat_src.push_str(" (local i32)");
        }
        wat_src.push_str(")\n");
    }
    wat_src.push_str("  (func (export \"cz_tick\") (local i32))\n)");
    rejects(&wat_src, "limit is 2048");
}

#[test]
fn vector_9_rejects_65_types() {
    let mut wat_src = String::from("(module\n");
    for _ in 0..65 {
        wat_src.push_str("  (type (func))\n");
    }
    wat_src.push_str("  (func (export \"cz_tick\") (type 0))\n)");
    rejects(&wat_src, "limit is 64");
}

#[test]
fn vector_9_rejects_33_params() {
    let params = " (param i32)".repeat(33);
    let wat_src = format!("(module (type $big (func{params})) (func (export \"cz_tick\")))");
    rejects(&wat_src, "limit is 32");
}

#[test]
fn vector_9_rejects_externref_table_and_global() {
    rejects(
        r#"(module (table 1 1 externref) (func (export "cz_tick")))"#,
        "feature set",
    );
    rejects(
        r#"(module (global externref (ref.null extern)) (func (export "cz_tick")))"#,
        "feature set",
    );
}

#[test]
fn vector_9_rejects_unexported_memory() {
    rejects(
        r#"(module (memory 1 1) (func (export "cz_tick")))"#,
        "must export \"memory\"",
    );
}

#[test]
fn vector_9_rejects_non_exported_mutable_global_beyond_stack_pointer() {
    // Global 0 as mut i64 is not LLVM's mut i32 stack pointer -> rejected.
    rejects(
        r#"(module (global (mut i64) (i64.const 0)) (func (export "cz_tick")))"#,
        "non-exported mutable global",
    );
    // Global 1 as mut i32 (unexported) -> rejected.
    rejects(
        r#"(module
          (global (mut i32) (i32.const 16384))
          (global (mut i32) (i32.const 0))
          (func (export "cz_tick")))"#,
        "non-exported mutable global",
    );
}

#[test]
fn vector_9_rejects_min_avg_bytes_per_function_under_40() {
    // 50 tiny functions (~25 bytes each) => total code size >= 1000 bytes, avg < 40 bytes/fn.
    let mut wat_src = String::from("(module\n");
    let body = " (nop)".repeat(22);
    for _ in 0..49 {
        wat_src.push_str(&format!("  (func{body})\n"));
    }
    wat_src.push_str(&format!("  (func (export \"cz_tick\"){body})\n)"));
    rejects(&wat_src, "average bytes per function");
}

#[test]
fn rejects_too_many_globals_exports_and_data_segments() {
    let mut g_wat = String::from("(module\n");
    for _ in 0..65 {
        g_wat.push_str("  (global i32 (i32.const 0))\n");
    }
    g_wat.push_str("  (func (export \"cz_tick\"))\n)");
    rejects(&g_wat, "limit is 64");

    let mut e_wat = String::from("(module (global i32 (i32.const 0))\n");
    for i in 0..16 {
        e_wat.push_str(&format!("  (export \"g{i}\" (global 0))\n"));
    }
    e_wat.push_str("  (func (export \"cz_tick\"))\n)");
    rejects(&e_wat, "limit 16");

    let mut d_wat = String::from("(module (memory (export \"memory\") 1 1)\n");
    for _ in 0..1001 {
        d_wat.push_str("  (data (i32.const 0) \"a\")\n");
    }
    d_wat.push_str("  (func (export \"cz_tick\"))\n)");
    rejects(&d_wat, "limit is 1000");
}

#[test]
fn rejects_exported_global_name_over_64_bytes() {
    let ok_name = "g".repeat(64);
    let ok_wat = format!(
        "(module (global (export \"{ok_name}\") (mut i32) (i32.const 0)) (func (export \"cz_tick\")))"
    );
    assert_eq!(check(&module(&ok_wat), 2), Ok(()));

    let bad_name = "g".repeat(65);
    let mut_bad_wat = format!(
        "(module (global (export \"{bad_name}\") (mut i32) (i32.const 0)) (func (export \"cz_tick\")))"
    );
    rejects(&mut_bad_wat, "limit is 64");

    let imm_bad_wat = format!(
        "(module (global (export \"{bad_name}\") i32 (i32.const 0)) (func (export \"cz_tick\")))"
    );
    rejects(&imm_bad_wat, "limit is 64");
}

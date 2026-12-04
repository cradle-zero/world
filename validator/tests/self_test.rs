//! The validator must accept minimal good Construct v1 and Reflex v2 modules and reject every
//! known bad shape, maintaining 100% 13-section parity with `cz_engine::vm`.

use cz_validator::{check, check_v2};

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

const GOOD_V2: &str = r#"(module
  (import "cz_v2" "cz_v2_vital" (func (param i32) (result i64)))
  (import "cz_v2" "cz_v2_radar" (func (param i32 i32 i32) (result i64)))
  (import "cz_v2" "cz_v2_cell" (func (param i32 i32 i32) (result i64)))
  (import "cz_v2" "cz_v2_scratch_read" (func (param i32) (result i64)))
  (import "cz_v2" "cz_v2_scratch_write" (func (param i32 i64) (result i32)))
  (memory (export "memory") 1 1)
  (global (export "__stack_pointer") (mut i32) (i32.const 16384))
  (func (export "cz_decide") (result i64)
    (drop (call 0 (i32.const 0)))
    (i64.const 0)))"#;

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

fn rejects_v2(text: &str, limit: u64, needle: &str) {
    let issues = check_v2(&module(text), limit).expect_err("v2 module must be rejected");
    assert!(
        issues.iter().any(|issue| issue.contains(needle)),
        "expected a v2 issue containing {needle:?}, got {issues:?}"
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
        issues.iter().any(|issue| issue.contains("(402)")),
        "expected (402) custom section issue, got {issues:?}"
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

// ---------------------------------------------------------------------------
// ABI v2 (`cz_v2`) Reflex validator parity and red-team tests
// ---------------------------------------------------------------------------

#[test]
fn v2_accepts_minimal_reflex_with_or_without_stack_pointer_export() {
    assert_eq!(check_v2(&module(GOOD_V2), 1), Ok(()));
    assert!(
        check(&module(GOOD_V2), 1).is_err(),
        "v2 module must fail v1 check"
    );
    assert!(
        check_v2(&module(GOOD), 1).is_err(),
        "v1 module must fail v2 check"
    );

    let unexported_sp = r#"(module
      (memory (export "memory") 1 1)
      (global (mut i32) (i32.const 16384))
      (func (export "cz_decide") (result i64) (i64.const 0)))"#;
    assert_eq!(check_v2(&module(unexported_sp), 1), Ok(()));

    // Active data segment targeting memory 0 with i32.const offset is permitted.
    let active_data = r#"(module
      (memory (export "memory") 1 1)
      (data (i32.const 0) "abcd")
      (func (export "cz_decide") (result i64) (i64.const 0)))"#;
    assert_eq!(check_v2(&module(active_data), 1), Ok(()));
}

#[test]
fn v2_rejects_custom_section_with_402() {
    let with_custom = append_custom_section(&module(GOOD_V2), "name", &[0, 1, 2]);
    let issues = check_v2(&with_custom, 1).expect_err("custom section must fail");
    assert!(
        issues.iter().any(|issue| issue.contains("(402)")),
        "expected (402), got {issues:?}"
    );
}

#[test]
fn v2_rejects_cross_abi_cz_v1_import_with_405() {
    rejects_v2(
        r#"(module
          (import "cz_v1" "cz_v1_draw_joules" (func (param i64) (result i64)))
          (memory (export "memory") 1 1)
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(405)",
    );
}

#[test]
fn v2_rejects_passive_data_and_datacount_with_403() {
    // Passive data segment triggers both passive DataSection and DataCountSection -> (403).
    rejects_v2(
        r#"(module
          (memory (export "memory") 1 1)
          (data "secret")
          (func (export "cz_decide") (result i64)
            (data.drop 0)
            (i64.const 0)))"#,
        1,
        "(403)",
    );
}

#[test]
fn v2_rejects_passive_and_declarative_element_segments_with_403() {
    rejects_v2(
        r#"(module
          (table 1 1 funcref)
          (func $f)
          (elem func $f)
          (func (export "cz_decide") (result i64)
            (elem.drop 0)
            (i64.const 0)))"#,
        1,
        "(403)",
    );
    rejects_v2(
        r#"(module
          (func $f)
          (elem declare func $f)
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(403)",
    );
}

#[test]
fn v2_rejects_exported_and_hidden_mutable_globals_with_404() {
    // Exported mutable global at index 1 (would be allowed in v1, unconditionally banned in v2).
    rejects_v2(
        r#"(module
          (memory (export "memory") 1 1)
          (global (export "__stack_pointer") (mut i32) (i32.const 16384))
          (global (export "state") (mut i64) (i64.const 0))
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(404)",
    );
    // Exported mutable global 0 with type i64 (not mut i32).
    rejects_v2(
        r#"(module
          (memory (export "memory") 1 1)
          (global (export "__stack_pointer") (mut i64) (i64.const 0))
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(404)",
    );
    // Unexported mutable global 1.
    rejects_v2(
        r#"(module
          (memory (export "memory") 1 1)
          (global (mut i32) (i32.const 16384))
          (global (mut i32) (i32.const 0))
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(404)",
    );
}

#[test]
fn v2_rejects_unauthorized_exports_and_bad_stack_pointer_with_405() {
    // __stack_pointer referencing immutable global 0.
    rejects_v2(
        r#"(module
          (memory (export "memory") 1 1)
          (global (export "__stack_pointer") i32 (i32.const 16384))
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(405)",
    );
    // Unauthorized immutable global export.
    rejects_v2(
        r#"(module
          (memory (export "memory") 1 1)
          (global (export "const_g") i32 (i32.const 0))
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(405)",
    );
    // Wrong cz_decide signature () -> ().
    rejects_v2(
        r#"(module
          (memory (export "memory") 1 1)
          (func (export "cz_decide")))"#,
        1,
        "(405)",
    );
}

#[test]
fn v2_rejects_memory_over_limit_unexported_memory_start_and_floats() {
    rejects_v2(
        r#"(module
          (memory (export "memory") 1 2)
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(406)",
    );
    rejects_v2(
        r#"(module
          (memory 1 1)
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(406)",
    );
    rejects_v2(
        r#"(module
          (func $s)
          (start $s)
          (func (export "cz_decide") (result i64) (i64.const 0)))"#,
        1,
        "(403)",
    );
    rejects_v2(
        r#"(module
          (func (export "cz_decide") (result i64)
            (drop (f64.const 1.5))
            (i64.const 0)))"#,
        1,
        "(403)",
    );
}

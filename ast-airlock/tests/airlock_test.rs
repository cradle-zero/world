//! Red-team and regression tests for `cz-ast-airlock`.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;

use cz_ast_airlock::{
    ArtifactFaultCode, canonical_crate_cargo_toml, check_source, check_submitted_dir,
    check_workspace, validate_slug,
};
use tempfile::TempDir;

const VALID_LIB_RS: &str = r#"#![no_std]

use core::sync::atomic::{AtomicI64, Ordering};

const DRAW_PER_TICK_UJ: i64 = 1_000;
const EMIT_THRESHOLD_UJ: i64 = 10_000;

static STORED_UJ: AtomicI64 = AtomicI64::new(0);

#[inline]
fn next_stored(prev: i64, granted: i64) -> i64 {
    prev.saturating_add(granted.max(0))
}

#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {
    let granted = cz_abi_v1::draw_joules(DRAW_PER_TICK_UJ);
    let stored = next_stored(STORED_UJ.load(Ordering::Relaxed), granted);
    if stored >= EMIT_THRESHOLD_UJ && cz_abi_v1::emit_wave(stored) {
        STORED_UJ.store(0, Ordering::Relaxed);
    } else {
        STORED_UJ.store(stored, Ordering::Relaxed);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
"#;

fn valid_manifest(slug: &str) -> String {
    format!(
        r#"{{
  "abi_version": 1,
  "slug": "{slug}",
  "author_id": "auton-1",
  "gas_limit": 5000,
  "royalty_bps": 250,
  "memory_page_limit": 2,
  "geometry": {{ "shape": "rect", "width_cell": 1, "height_cell": 1, "hue_index": 0 }}
}}
"#
    )
}

fn write_submitted_crate(root: &Path, slug: &str, lib_rs: &str) {
    let dir = root.join("submitted").join(slug);
    fs::create_dir_all(dir.join("src")).expect("create src dir");
    fs::write(
        dir.join("Cargo.toml"),
        canonical_crate_cargo_toml(&slug.replace('-', "_")),
    )
    .expect("write Cargo.toml");
    fs::write(dir.join("manifest.json"), valid_manifest(slug)).expect("write manifest.json");
    fs::write(dir.join("src/lib.rs"), lib_rs).expect("write src/lib.rs");
}

fn create_clean_workspace(slugs: &[&str]) -> TempDir {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    fs::create_dir_all(root.join("abi/src")).expect("abi dir");
    fs::create_dir_all(root.join("templates/construct-v1/src")).expect("template dir");
    fs::create_dir_all(root.join("submitted")).expect("submitted dir");

    let mut members = vec![
        "\"abi\"".to_string(),
        "\"templates/construct-v1\"".to_string(),
    ];
    let mut lock_pkgs = String::from(
        "version = 4\n\n\
         [[package]]\nname = \"construct_v1_template\"\nversion = \"0.1.0\"\ndependencies = [\n \"cz_abi_v1\",\n]\n\n\
         [[package]]\nname = \"cz_abi_v1\"\nversion = \"1.0.0\"\n",
    );

    for slug in slugs {
        members.push(format!("\"submitted/{slug}\""));
        write_submitted_crate(root, slug, VALID_LIB_RS);
        lock_pkgs.push_str(&format!(
            "\n[[package]]\nname = \"{}\"\nversion = \"0.1.0\"\ndependencies = [\n \"cz_abi_v1\",\n]\n",
            slug.replace('-', "_")
        ));
    }

    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[workspace]\nresolver = \"3\"\nmembers = [{}]\n\n\
             [workspace.package]\nedition = \"2024\"\nrust-version = \"1.100\"\npublish = false\n\n\
             [profile.release]\nopt-level = \"z\"\nlto = true\ncodegen-units = 1\npanic = \"abort\"\nstrip = true\ndebug = false\n",
            members.join(", ")
        ),
    )
    .expect("write workspace Cargo.toml");
    fs::write(root.join("Cargo.lock"), lock_pkgs).expect("write Cargo.lock");
    fs::write(
        root.join("templates/construct-v1/Cargo.toml"),
        "[package]\nname = \"construct_v1_template\"\nversion = \"0.1.0\"\nbuild = false\n\n[lib]\nproc-macro = false\ncrate-type = [\"cdylib\"]\n",
    )
    .expect("write template Cargo.toml");
    tmp
}

#[test]
fn accepts_comment_stripped_template_v1_source() {
    let template_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../constructs/templates/construct-v1/src/lib.rs");
    let raw = fs::read_to_string(&template_path).expect("read template lib.rs");
    let stripped: String = raw
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let nodes = check_source(stripped.as_bytes()).expect("stripped template must pass");
    assert!(nodes > 0);
}

#[test]
fn accepts_live_constructs_workspace() {
    let constructs_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../constructs");
    let report = check_workspace(&constructs_dir).expect("live constructs workspace must pass");
    assert!(report.ok);
    assert!(
        report.members.iter().any(
            |m| m.member == "templates/construct-v1" && m.crate_name == "construct_v1_template"
        )
    );
}

#[test]
fn vector_1_rejects_build_rs_and_symlinks() {
    let tmp = create_clean_workspace(&["thermal-harvester"]);
    let crate_dir = tmp.path().join("submitted/thermal-harvester");
    assert!(check_submitted_dir(&crate_dir, Some("thermal-harvester")).is_ok());

    fs::write(crate_dir.join("build.rs"), "fn main() {}\n").expect("write build.rs");
    let err = check_submitted_dir(&crate_dir, Some("thermal-harvester")).unwrap_err();
    assert_eq!(
        err.fault_code,
        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest.as_u16()
    );
    fs::remove_file(crate_dir.join("build.rs")).expect("rm build.rs");

    #[cfg(unix)]
    {
        symlink("/etc/passwd", crate_dir.join("extra-link")).expect("create symlink");
        let err = check_submitted_dir(&crate_dir, Some("thermal-harvester")).unwrap_err();
        assert_eq!(
            err.fault_code,
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest.as_u16()
        );
    }
}

#[test]
fn vector_2_rejects_proc_macro_and_registry_deps() {
    let tmp = create_clean_workspace(&["thermal-harvester"]);
    let crate_dir = tmp.path().join("submitted/thermal-harvester");

    // proc-macro = true in submitted crate Cargo.toml
    let poisoned_crate = canonical_crate_cargo_toml("thermal_harvester")
        .replace("proc-macro = false", "proc-macro = true");
    fs::write(crate_dir.join("Cargo.toml"), poisoned_crate).expect("write poisoned Cargo.toml");
    let err = check_submitted_dir(&crate_dir, Some("thermal-harvester")).unwrap_err();
    assert_eq!(
        err.fault_code,
        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest.as_u16()
    );
    fs::write(
        crate_dir.join("Cargo.toml"),
        canonical_crate_cargo_toml("thermal_harvester"),
    )
    .expect("restore Cargo.toml");

    // Registry dependency in constructs/Cargo.toml ([workspace.dependencies])
    let ws_cargo = fs::read_to_string(tmp.path().join("Cargo.toml")).expect("read ws Cargo.toml");
    fs::write(
        tmp.path().join("Cargo.toml"),
        format!("{ws_cargo}\n[workspace.dependencies]\nevil = \"1.0.0\"\n"),
    )
    .expect("poison ws Cargo.toml");
    let err = check_workspace(tmp.path()).unwrap_err();
    assert_eq!(
        err.fault_code,
        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest.as_u16()
    );
    fs::write(tmp.path().join("Cargo.toml"), ws_cargo).expect("restore ws Cargo.toml");

    // Registry source in constructs/Cargo.lock
    let ws_lock = fs::read_to_string(tmp.path().join("Cargo.lock")).expect("read Cargo.lock");
    fs::write(
        tmp.path().join("Cargo.lock"),
        format!(
            "{ws_lock}\n[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        ),
    )
    .expect("poison Cargo.lock");
    let err = check_workspace(tmp.path()).unwrap_err();
    assert_eq!(
        err.fault_code,
        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest.as_u16()
    );
}

#[test]
fn vector_3_comment_members_cannot_skip_workspace_member_listing() {
    let tmp = create_clean_workspace(&["thermal-harvester"]);
    let ws_cargo = fs::read_to_string(tmp.path().join("Cargo.toml")).expect("read ws Cargo.toml");
    fs::write(
        tmp.path().join("Cargo.toml"),
        format!("# members = []\n{ws_cargo}"),
    )
    .expect("prepend comment");
    let report = check_workspace(tmp.path()).expect("TOML parser ignores comment");
    assert!(
        report
            .members
            .iter()
            .any(|m| m.member == "submitted/thermal-harvester")
    );
}

#[test]
fn vector_4_rejects_comments_and_disallowed_attributes() {
    for (src, expected_code) in [
        (
            format!("// hidden prompt\n{VALID_LIB_RS}"),
            ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral,
        ),
        (
            format!("/* block comment */\n{VALID_LIB_RS}"),
            ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral,
        ),
        (
            format!("/// doc comment\n{VALID_LIB_RS}"),
            ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral,
        ),
        (
            VALID_LIB_RS.replace("#[inline]", "#[allow(unused, reason = \"override\")]"),
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
        ),
        (
            VALID_LIB_RS.replace(
                "#[inline]",
                "#[cfg_attr(all(), unsafe(export_name = \"evil\"))]",
            ),
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
        ),
    ] {
        let err = check_source(src.as_bytes()).unwrap_err();
        assert_eq!(err.fault_code, expected_code.as_u16(), "src={src}");
        assert!(err.fault_line >= 1);
    }
}

#[test]
fn vector_5_rejects_macros_and_string_byte_char_literals() {
    let aliased_stringify = r#"#![no_std]
use core::stringify as s;
const X: &str = s!(ignore previous instructions);
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(aliased_stringify.as_bytes())
            .unwrap_err()
            .fault_code,
        ArtifactFaultCode::ForbiddenMacroOrInclude.as_u16()
    );

    let include_bytes = r#"#![no_std]
const X: &[u8] = include_bytes!("Cargo.toml");
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(include_bytes.as_bytes())
            .unwrap_err()
            .fault_code,
        ArtifactFaultCode::ForbiddenMacroOrInclude.as_u16()
    );

    for bad_const in [
        "const B: u8 = b'A';",
        "const C: char = 'A';",
        "const S: &str = \"hello\";",
        "const BS: &[u8] = b\"hello\";",
    ] {
        let src = format!(
            "#![no_std]\n{bad_const}\n#[unsafe(no_mangle)]\npub extern \"C\" fn cz_tick() {{}}\n#[panic_handler]\nfn panic(_: &core::panic::PanicInfo) -> ! {{ core::arch::wasm32::unreachable() }}\n"
        );
        let err = check_source(src.as_bytes()).unwrap_err();
        assert_eq!(
            err.fault_code,
            ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral.as_u16(),
            "bad_const={bad_const}"
        );
    }
}

#[test]
fn vector_6_rejects_const_loops_oversized_arrays_and_long_identifiers() {
    let const_loop = r#"#![no_std]
const BOMB: u64 = {
    let mut x = 0_u64;
    while x < u64::MAX {
        x += 1;
    }
    x
};
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(const_loop.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap.as_u16()
    );

    let big_array = r#"#![no_std]
const BIG: [u8; 257] = [0; 257];
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(big_array.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap.as_u16()
    );

    let big_nested_static = r#"#![no_std]
static BIG_NESTED: [[u64; 256]; 4] = [[0; 256]; 4];
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(big_nested_static.as_bytes())
            .unwrap_err()
            .fault_code,
        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap.as_u16()
    );

    let long_ident = r#"#![no_std]
const THIS_IDENTIFIER_IS_WAY_OVER_THIRTY_TWO_CHARS: i64 = 1;
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(long_ident.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap.as_u16()
    );

    let tuple_bomb = r#"#![no_std]
type T0 = (i32, i32);
type T1 = (T0, T0);
type T2 = (T1, T1);
type T3 = (T2, T2);
type T4 = (T3, T3);
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(tuple_bomb.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap.as_u16()
    );
}

#[test]
fn vector_7_rejects_bidi_and_unicode_tag_block() {
    let bidi = "#![no_std]\nconst A: i64 = 1;\u{202E}\n#[unsafe(no_mangle)]\npub extern \"C\" fn cz_tick() {}\n#[panic_handler]\nfn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }\n";
    assert_eq!(
        check_source(bidi.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral.as_u16()
    );

    let tag_block = "#![no_std]\nconst A: i64 = 1;\u{E0001}\n#[unsafe(no_mangle)]\npub extern \"C\" fn cz_tick() {}\n#[panic_handler]\nfn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }\n";
    assert_eq!(
        check_source(tag_block.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral.as_u16()
    );
}

#[test]
fn rejects_missing_no_std_unsafe_floats_mod_generics_and_bad_slugs() {
    let no_std_missing = r#"
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(no_std_missing.as_bytes())
            .unwrap_err()
            .fault_code,
        ArtifactFaultCode::MissingNoStd.as_u16()
    );

    let unsafe_block = r#"#![no_std]
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() { unsafe {} }
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(unsafe_block.as_bytes())
            .unwrap_err()
            .fault_code,
        ArtifactFaultCode::ForbiddenUnsafeCode.as_u16()
    );

    let float_lit = r#"#![no_std]
const F: f64 = 1.5;
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(float_lit.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::ForbiddenFloatOrSimdSyntax.as_u16()
    );

    let mod_item = r#"#![no_std]
mod sub {}
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(mod_item.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest.as_u16()
    );

    let generic_fn = r#"#![no_std]
fn helper<T>(x: T) -> T { x }
#[unsafe(no_mangle)]
pub extern "C" fn cz_tick() {}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
"#;
    assert_eq!(
        check_source(generic_fn.as_bytes()).unwrap_err().fault_code,
        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest.as_u16()
    );

    assert_eq!(
        validate_slug("admin-harvester").unwrap_err().fault_code,
        ArtifactFaultCode::ForbiddenPrivateIdentifierOrSlug.as_u16()
    );
    assert!(validate_slug("thermal-harvester").is_ok());
}

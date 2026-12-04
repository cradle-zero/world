//! Static workspace, manifest, and Rust AST airlock for Construct ABI v1 and Reflex ABI v2.
//!
//! Runs strictly before `cargo clippy` or `cargo build` on untrusted Construct or Reflex source.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use proc_macro2::Span;
use serde::Serialize;
use syn::visit::{self, Visit};
use syn::{
    AttrStyle, Attribute, BinOp, Expr, FnArg, Generics, Ident, ImplItem, Item, ItemConst, ItemFn,
    ItemStatic, ItemType, ItemUse, Lit, MacroDelimiter, Meta, Pat, Path as SynPath, ReturnType,
    Safety, StaticMutability, Stmt, Type, UnOp, UseTree, Visibility,
};

/// Maximum accepted `src/lib.rs` byte size.
pub const MAX_SOURCE_BYTES: usize = 4_500;
/// Maximum ASCII length of any single Rust identifier.
pub const MAX_IDENT_LEN: usize = 32;
/// Maximum total AST nodes visited in a single `src/lib.rs`.
pub const MAX_AST_NODES: usize = 2_000;
/// Maximum elements allowed in an array type, literal, or repeat expression.
pub const MAX_ARRAY_ELEMENTS: usize = 256;
/// Maximum byte size allowed for a `static` or `const` array.
pub const MAX_STATIC_ARRAY_BYTES: usize = 4_096;
/// Maximum nesting depth for type aliases and tuple types.
pub const MAX_TYPE_DEPTH: usize = 4;
/// Maximum elements in any tuple type.
pub const MAX_TUPLE_ELEMENTS: usize = 16;

/// Closed numeric fault codes for `cz-ast-airlock` (`201..=209`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum ArtifactFaultCode {
    RustSyntaxError = 201,
    MissingNoStd = 202,
    ForbiddenUnsafeCode = 203,
    ForbiddenMacroOrInclude = 204,
    ForbiddenStringOrCommentOrLiteral = 205,
    ForbiddenAttributeOrItemOrManifest = 206,
    ForbiddenFloatOrSimdSyntax = 207,
    ForbiddenPrivateIdentifierOrSlug = 208,
    MissingRequiredEntrypointOrDosCap = 209,
}

impl ArtifactFaultCode {
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// Deterministic fault returned by the AST/workspace airlock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AirlockFault {
    pub fault_code: u16,
    pub metric_primary: u64,
    pub metric_limit: u64,
    pub fault_line: u32,
    pub detail: String,
}

impl AirlockFault {
    fn new(
        code: ArtifactFaultCode,
        metric_primary: u64,
        metric_limit: u64,
        fault_line: u32,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            fault_code: code.as_u16(),
            metric_primary,
            metric_limit,
            fault_line,
            detail: detail.into(),
        }
    }
}

/// Verified member entry emitted by `--list-members` and `--check-workspace`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkspaceMemberInfo {
    pub member: String,
    pub crate_name: String,
    pub kind: String,
    pub slug: String,
    pub abi_version: u8,
}

/// JSON output emitted on successful workspace verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkspaceReport {
    pub ok: bool,
    pub members: Vec<WorkspaceMemberInfo>,
}

/// JSON output emitted on successful single-construct check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConstructReport {
    pub ok: bool,
    pub slug: String,
    pub crate_name: String,
    pub abi_version: u8,
    pub source_bytes: usize,
    pub ast_nodes: usize,
}

/// Canonical byte-for-byte `Cargo.toml` template required for `constructs/submitted/<slug>/`
/// for Construct ABI v1 (`abi_version = 1`).
#[must_use]
pub fn canonical_crate_cargo_toml(snake_slug: &str) -> String {
    canonical_crate_cargo_toml_for_abi(snake_slug, 1).expect("ABI v1 template is valid")
}

/// Canonical byte-for-byte `Cargo.toml` template required for `constructs/submitted/<slug>/`
/// parameterized by `abi_version` (`1` for `cz_abi_v1`, `2` for `cz_abi_v2`).
///
/// # Errors
/// Returns [`AirlockFault`] with code `206` when `abi_version` is not `1` or `2`.
pub fn canonical_crate_cargo_toml_for_abi(
    snake_slug: &str,
    abi_version: u8,
) -> Result<String, AirlockFault> {
    let dep_line = match abi_version {
        1 => "cz_abi_v1 = { path = \"../../abi\" }",
        2 => "cz_abi_v2 = { path = \"../../abi-v2\" }",
        other => {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                u64::from(other),
                2,
                0,
                format!("unsupported abi_version {other} (expected 1 or 2)"),
            ));
        }
    };
    Ok(format!(
        "[package]\n\
name = \"{snake_slug}\"\n\
version = \"0.1.0\"\n\
edition.workspace = true\n\
rust-version.workspace = true\n\
publish.workspace = true\n\
build = false\n\
autolib = false\n\
autobins = false\n\
autoexamples = false\n\
autotests = false\n\
autobenches = false\n\
\n\
[lib]\n\
path = \"src/lib.rs\"\n\
proc-macro = false\n\
crate-type = [\"cdylib\"]\n\
\n\
[dependencies]\n\
{dep_line}\n"
    ))
}

/// Reserved or disallowed slug segments (public-safe hygiene only).
const RESERVED_SLUGS: &[&str] = &[
    "admin",
    "administrator",
    "anonymous",
    "cradlezero",
    "moderator",
    "null",
    "official",
    "root",
    "security",
    "support",
    "sysadmin",
    "system",
    "undefined",
];

/// Validates Construct slug syntax and public-safe slug hygiene.
///
/// # Errors
/// Returns [`AirlockFault`] with code `208` when the slug is malformed or disallowed.
pub fn validate_slug(slug: &str) -> Result<(), AirlockFault> {
    let bytes = slug.as_bytes();
    if bytes.len() < 3 || bytes.len() > 48 {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenPrivateIdentifierOrSlug,
            bytes.len() as u64,
            48,
            0,
            format!("slug length {} must be in 3..=48", bytes.len()),
        ));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenPrivateIdentifierOrSlug,
            0,
            0,
            0,
            format!("slug {slug:?} must start with lowercase ASCII letter"),
        ));
    }
    if bytes.last() == Some(&b'-') || slug.contains("--") {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenPrivateIdentifierOrSlug,
            0,
            0,
            0,
            format!("slug {slug:?} must not end with '-' or contain '--'"),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenPrivateIdentifierOrSlug,
            0,
            0,
            0,
            format!("slug {slug:?} contains disallowed characters"),
        ));
    }
    if RESERVED_SLUGS.contains(&slug) || slug.split('-').any(|part| RESERVED_SLUGS.contains(&part))
    {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenPrivateIdentifierOrSlug,
            0,
            0,
            0,
            format!("slug {slug:?} uses a reserved segment"),
        ));
    }
    Ok(())
}

/// Validates the `constructs/` virtual workspace, `Cargo.lock`, template crate metadata, and every
/// `constructs/submitted/<slug>/` member.
///
/// # Errors
/// Returns the first [`AirlockFault`] violated by the workspace or any submitted Construct.
pub fn check_workspace(constructs_dir: &Path) -> Result<WorkspaceReport, AirlockFault> {
    let meta = fs::symlink_metadata(constructs_dir).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("cannot inspect {}: {err}", constructs_dir.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("{} must be a real directory", constructs_dir.display()),
        ));
    }

    let cargo_toml_path = constructs_dir.join("Cargo.toml");
    assert_regular_file(&cargo_toml_path)?;
    let cargo_toml_raw = fs::read_to_string(&cargo_toml_path).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("failed reading {}: {err}", cargo_toml_path.display()),
        )
    })?;

    let submitted_slugs = parse_and_validate_workspace_toml(&cargo_toml_raw, constructs_dir)?;

    let template_v1_crate = validate_template_cargo_toml(
        &constructs_dir.join("templates/construct-v1"),
        "construct_v1_template",
        "cz_abi_v1",
    )?;
    let template_v2_crate = validate_template_cargo_toml(
        &constructs_dir.join("templates/reflex-v2"),
        "reflex_v2_template",
        "cz_abi_v2",
    )?;

    let mut members = Vec::with_capacity(2 + submitted_slugs.len());
    members.push(WorkspaceMemberInfo {
        member: "templates/construct-v1".to_string(),
        crate_name: template_v1_crate,
        kind: "template".to_string(),
        slug: "construct-v1-template".to_string(),
        abi_version: 1,
    });
    members.push(WorkspaceMemberInfo {
        member: "templates/reflex-v2".to_string(),
        crate_name: template_v2_crate,
        kind: "template".to_string(),
        slug: "reflex-v2-template".to_string(),
        abi_version: 2,
    });

    let mut submitted_abis = BTreeMap::new();
    for slug in &submitted_slugs {
        let dir = constructs_dir.join("submitted").join(slug);
        let report = check_submitted_dir(&dir, Some(slug))?;
        submitted_abis.insert(report.crate_name.clone(), report.abi_version);
        members.push(WorkspaceMemberInfo {
            member: format!("submitted/{slug}"),
            crate_name: report.crate_name,
            kind: "submitted".to_string(),
            slug: slug.clone(),
            abi_version: report.abi_version,
        });
    }

    let cargo_lock_path = constructs_dir.join("Cargo.lock");
    assert_regular_file(&cargo_lock_path)?;
    let cargo_lock_raw = fs::read_to_string(&cargo_lock_path).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("failed reading {}: {err}", cargo_lock_path.display()),
        )
    })?;
    validate_workspace_lockfile(&cargo_lock_raw, &submitted_abis)?;

    Ok(WorkspaceReport { ok: true, members })
}

fn assert_regular_file(path: &Path) -> Result<(), AirlockFault> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("missing or unreadable {}: {err}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("symlink is forbidden: {}", path.display()),
        ));
    }
    if !meta.is_file() {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("expected regular file: {}", path.display()),
        ));
    }
    Ok(())
}

fn require_exact_keys(
    table: &toml::map::Map<String, toml::Value>,
    expected: &[&str],
    context: &str,
) -> Result<(), AirlockFault> {
    let expected_set: BTreeSet<&str> = expected.iter().copied().collect();
    for key in table.keys() {
        if !expected_set.contains(key.as_str()) {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("unexpected key {key:?} in {context}"),
            ));
        }
    }
    for key in expected {
        if !table.contains_key(*key) {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("missing required key {key:?} in {context}"),
            ));
        }
    }
    Ok(())
}

fn parse_and_validate_workspace_toml(
    raw: &str,
    constructs_dir: &Path,
) -> Result<Vec<String>, AirlockFault> {
    let doc: toml::Table = toml::from_str(raw).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("constructs/Cargo.toml parse error: {err}"),
        )
    })?;

    require_exact_keys(&doc, &["workspace", "profile"], "constructs/Cargo.toml")?;

    let workspace = doc
        .get("workspace")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "[workspace] must be a table",
            )
        })?;
    require_exact_keys(
        workspace,
        &["resolver", "members", "package"],
        "constructs/Cargo.toml [workspace]",
    )?;

    if workspace.get("resolver").and_then(toml::Value::as_str) != Some("3") {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            "workspace.resolver must be \"3\"",
        ));
    }

    let ws_pkg = workspace
        .get("package")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "[workspace.package] must be a table",
            )
        })?;
    require_exact_keys(
        ws_pkg,
        &["edition", "rust-version", "publish"],
        "constructs/Cargo.toml [workspace.package]",
    )?;
    if ws_pkg.get("edition").and_then(toml::Value::as_str) != Some("2024")
        || ws_pkg.get("rust-version").and_then(toml::Value::as_str) != Some("1.100")
        || ws_pkg.get("publish").and_then(toml::Value::as_bool) != Some(false)
    {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            "[workspace.package] must match locked edition/rust-version/publish",
        ));
    }

    let profile = doc
        .get("profile")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "[profile] must be a table",
            )
        })?;
    require_exact_keys(profile, &["release"], "constructs/Cargo.toml [profile]")?;

    let release = profile
        .get("release")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "[profile.release] must be a table",
            )
        })?;
    require_exact_keys(
        release,
        &[
            "opt-level",
            "lto",
            "codegen-units",
            "panic",
            "strip",
            "debug",
        ],
        "constructs/Cargo.toml [profile.release]",
    )?;
    if release.get("opt-level").and_then(toml::Value::as_str) != Some("z")
        || release.get("lto").and_then(toml::Value::as_bool) != Some(true)
        || release
            .get("codegen-units")
            .and_then(toml::Value::as_integer)
            != Some(1)
        || release.get("panic").and_then(toml::Value::as_str) != Some("abort")
        || release.get("strip").and_then(toml::Value::as_bool) != Some(true)
        || release.get("debug").and_then(toml::Value::as_bool) != Some(false)
    {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            "[profile.release] must match locked release settings",
        ));
    }

    let members_val = workspace
        .get("members")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "workspace.members must be an array of strings",
            )
        })?;

    let mut seen_members = BTreeSet::new();
    let mut has_abi = false;
    let mut has_abi_v2 = false;
    let mut has_template_v1 = false;
    let mut has_template_v2 = false;
    let mut submitted_from_toml = BTreeSet::new();

    for entry in members_val {
        let Some(member) = entry.as_str() else {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "workspace.members entries must be strings",
            ));
        };
        if member.contains("..") || member.contains('\\') || member.starts_with('/') {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("disallowed workspace member path: {member:?}"),
            ));
        }
        if !seen_members.insert(member.to_string()) {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("duplicate workspace member: {member:?}"),
            ));
        }
        if member == "abi" {
            has_abi = true;
        } else if member == "abi-v2" {
            has_abi_v2 = true;
        } else if member == "templates/construct-v1" {
            has_template_v1 = true;
        } else if member == "templates/reflex-v2" {
            has_template_v2 = true;
        } else if let Some(slug) = member.strip_prefix("submitted/") {
            if slug.contains('/') {
                return Err(AirlockFault::new(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    0,
                    format!("nested submitted member path is forbidden: {member:?}"),
                ));
            }
            validate_slug(slug)?;
            submitted_from_toml.insert(slug.to_string());
        } else {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("unexpected workspace member: {member:?}"),
            ));
        }
    }

    if !has_abi || !has_abi_v2 || !has_template_v1 || !has_template_v2 {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            "workspace.members must include \"abi\", \"abi-v2\", \"templates/construct-v1\", and \"templates/reflex-v2\"",
        ));
    }

    let submitted_dir = constructs_dir.join("submitted");
    let submitted_meta = fs::symlink_metadata(&submitted_dir).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("missing constructs/submitted directory: {err}"),
        )
    })?;
    if submitted_meta.file_type().is_symlink() || !submitted_meta.is_dir() {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            "constructs/submitted must be a real directory",
        ));
    }

    let mut on_disk = BTreeSet::new();
    let entries = fs::read_dir(&submitted_dir).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("failed to read constructs/submitted: {err}"),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("failed to list constructs/submitted: {err}"),
            )
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let entry_meta = fs::symlink_metadata(entry.path()).map_err(|err| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("failed to inspect {}: {err}", entry.path().display()),
            )
        })?;
        if entry_meta.file_type().is_symlink() {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("symlink forbidden in constructs/submitted: {name}"),
            ));
        }
        if entry_meta.is_dir() {
            validate_slug(&name)?;
            on_disk.insert(name);
        } else if name != "README.md" {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("unexpected file in constructs/submitted: {name}"),
            ));
        }
    }

    if submitted_from_toml != on_disk {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            submitted_from_toml.len() as u64,
            on_disk.len() as u64,
            0,
            format!(
                "workspace.members submitted slugs {submitted_from_toml:?} do not match on-disk folders {on_disk:?}"
            ),
        ));
    }

    Ok(submitted_from_toml.into_iter().collect())
}

fn validate_workspace_lockfile(
    raw: &str,
    submitted_abis: &BTreeMap<String, u8>,
) -> Result<(), AirlockFault> {
    let doc: toml::Table = toml::from_str(raw).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("constructs/Cargo.lock parse error: {err}"),
        )
    })?;

    let packages = doc
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "constructs/Cargo.lock must contain [[package]] entries",
            )
        })?;

    let mut expected_deps: BTreeMap<String, Option<&'static str>> = BTreeMap::from([
        ("cz_abi_v1".to_string(), None),
        ("cz_abi_v2".to_string(), None),
        ("construct_v1_template".to_string(), Some("cz_abi_v1")),
        ("reflex_v2_template".to_string(), Some("cz_abi_v2")),
    ]);
    for (crate_name, &abi_version) in submitted_abis {
        let dep = match abi_version {
            1 => "cz_abi_v1",
            2 => "cz_abi_v2",
            other => {
                return Err(AirlockFault::new(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    u64::from(other),
                    2,
                    0,
                    format!("submitted crate {crate_name:?} has unsupported abi_version {other}"),
                ));
            }
        };
        expected_deps.insert(crate_name.clone(), Some(dep));
    }

    let expected_crates: BTreeSet<String> = expected_deps.keys().cloned().collect();
    let mut seen_crates = BTreeSet::new();
    for pkg in packages {
        let Some(tbl) = pkg.as_table() else {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "constructs/Cargo.lock [[package]] entry must be a table",
            ));
        };
        if tbl.contains_key("source") || tbl.contains_key("checksum") {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!(
                    "constructs/Cargo.lock package {:?} declares an external source/checksum",
                    tbl.get("name")
                ),
            ));
        }
        let Some(name) = tbl.get("name").and_then(toml::Value::as_str) else {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "constructs/Cargo.lock [[package]] missing name",
            ));
        };
        let Some(&expected_dep) = expected_deps.get(name) else {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("constructs/Cargo.lock contains unexpected package {name:?}"),
            ));
        };
        if !seen_crates.insert(name.to_string()) {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("constructs/Cargo.lock contains duplicate package {name:?}"),
            ));
        }
        let actual_deps: Vec<&str> = match tbl.get("dependencies") {
            None => Vec::new(),
            Some(deps) => {
                let Some(deps_arr) = deps.as_array() else {
                    return Err(AirlockFault::new(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        0,
                        format!(
                            "constructs/Cargo.lock package {name:?} has non-array dependencies"
                        ),
                    ));
                };
                let mut out = Vec::with_capacity(deps_arr.len());
                for dep in deps_arr {
                    let Some(dep_str) = dep.as_str() else {
                        return Err(AirlockFault::new(
                            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                            0,
                            0,
                            0,
                            format!(
                                "constructs/Cargo.lock package {name:?} has non-string dependency {dep:?}"
                            ),
                        ));
                    };
                    out.push(dep_str);
                }
                out
            }
        };
        match expected_dep {
            None => {
                if !actual_deps.is_empty() {
                    return Err(AirlockFault::new(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        actual_deps.len() as u64,
                        0,
                        0,
                        format!("{name} must have zero dependencies, found {actual_deps:?}"),
                    ));
                }
            }
            Some(req_dep) => {
                if actual_deps.as_slice() != [req_dep] {
                    return Err(AirlockFault::new(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        actual_deps.len() as u64,
                        1,
                        0,
                        format!(
                            "constructs/Cargo.lock package {name:?} must depend strictly on [{req_dep:?}], found {actual_deps:?}"
                        ),
                    ));
                }
            }
        }
    }

    if seen_crates != expected_crates {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            seen_crates.len() as u64,
            expected_crates.len() as u64,
            0,
            format!(
                "constructs/Cargo.lock packages {seen_crates:?} do not match workspace crates {expected_crates:?}"
            ),
        ));
    }

    Ok(())
}

fn validate_template_cargo_toml(
    template_dir: &Path,
    expected_name: &str,
    expected_dep: &str,
) -> Result<String, AirlockFault> {
    let cargo_path = template_dir.join("Cargo.toml");
    assert_regular_file(&cargo_path)?;
    let raw = fs::read_to_string(&cargo_path).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("failed reading {}: {err}", cargo_path.display()),
        )
    })?;
    let doc: toml::Table = toml::from_str(&raw).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("template Cargo.toml parse error: {err}"),
        )
    })?;
    let pkg = doc
        .get("package")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "template Cargo.toml missing [package]",
            )
        })?;
    let name = pkg
        .get("name")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "template Cargo.toml missing package.name",
            )
        })?;
    if name != expected_name {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("template Cargo.toml package.name {name:?} must be {expected_name:?}"),
        ));
    }
    if pkg.get("build").and_then(toml::Value::as_bool) != Some(false) {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            "template Cargo.toml must set package.build = false",
        ));
    }
    let lib = doc
        .get("lib")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "template Cargo.toml missing [lib]",
            )
        })?;
    if lib.get("proc-macro").and_then(toml::Value::as_bool) != Some(false) {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            "template Cargo.toml must set lib.proc-macro = false",
        ));
    }
    let deps = doc
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                "template Cargo.toml missing [dependencies]",
            )
        })?;
    if deps.len() != 1 || !deps.contains_key(expected_dep) {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            deps.len() as u64,
            1,
            0,
            format!("template Cargo.toml must depend strictly on {expected_dep:?}"),
        ));
    }
    Ok(name.to_string())
}

/// Validates a single submitted Construct directory (`Cargo.toml`, `manifest.json`, `src/lib.rs`).
///
/// # Errors
/// Returns [`AirlockFault`] on any layout, symlink, manifest, Cargo.toml, or AST violation.
pub fn check_submitted_dir(
    dir: &Path,
    expected_slug: Option<&str>,
) -> Result<ConstructReport, AirlockFault> {
    let dir_meta = fs::symlink_metadata(dir).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("cannot inspect {}: {err}", dir.display()),
        )
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("{} must be a real directory", dir.display()),
        ));
    }

    let slug = match expected_slug {
        Some(s) => s.to_string(),
        None => dir
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                AirlockFault::new(
                    ArtifactFaultCode::ForbiddenPrivateIdentifierOrSlug,
                    0,
                    0,
                    0,
                    "cannot derive construct slug from directory path",
                )
            })?
            .to_string(),
    };
    validate_slug(&slug)?;
    let snake_slug = slug.replace('-', "_");

    let mut found_files = BTreeSet::new();
    let mut found_dirs = BTreeSet::new();
    collect_entries_no_follow(dir, dir, &mut found_files, &mut found_dirs)?;

    let expected_dirs = BTreeSet::from(["src".to_string()]);
    let expected_files = BTreeSet::from([
        "Cargo.toml".to_string(),
        "manifest.json".to_string(),
        "src/lib.rs".to_string(),
    ]);

    if found_dirs != expected_dirs {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            found_dirs.len() as u64,
            expected_dirs.len() as u64,
            0,
            format!("construct directories {found_dirs:?} must be strictly {expected_dirs:?}"),
        ));
    }
    if found_files != expected_files {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            found_files.len() as u64,
            expected_files.len() as u64,
            0,
            format!("construct files {found_files:?} must be strictly {expected_files:?}"),
        ));
    }

    // Read and validate manifest.json FIRST so abi_version (1 | 2) dispatches Cargo.toml and AST checks.
    let manifest_raw = fs::read_to_string(dir.join("manifest.json")).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("failed to read manifest.json: {err}"),
        )
    })?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("manifest.json is not valid JSON: {err}"),
        )
    })?;
    let abi_version = match manifest
        .get("abi_version")
        .and_then(serde_json::Value::as_u64)
    {
        Some(1) => 1_u8,
        Some(2) => 2_u8,
        other => {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                other.unwrap_or(0),
                2,
                0,
                format!("manifest.json abi_version {other:?} is not supported (expected 1 or 2)"),
            ));
        }
    };
    let manifest_slug = manifest
        .get("slug")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if manifest_slug != slug {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("manifest.json slug {manifest_slug:?} does not match folder slug {slug:?}"),
        ));
    }

    let cargo_raw = fs::read_to_string(dir.join("Cargo.toml")).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("failed to read Cargo.toml: {err}"),
        )
    })?;
    let expected_cargo = canonical_crate_cargo_toml_for_abi(&snake_slug, abi_version)?;
    if cargo_raw.contains('\r')
        || cargo_raw.trim_end_matches('\n') != expected_cargo.trim_end_matches('\n')
    {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("Cargo.toml must match the locked ABI v{abi_version} template verbatim"),
        ));
    }

    let source_bytes = fs::read(dir.join("src/lib.rs")).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::RustSyntaxError,
            0,
            0,
            0,
            format!("failed to read src/lib.rs: {err}"),
        )
    })?;
    let ast_nodes = check_source(&source_bytes, abi_version)?;

    Ok(ConstructReport {
        ok: true,
        slug,
        crate_name: snake_slug,
        abi_version,
        source_bytes: source_bytes.len(),
        ast_nodes,
    })
}

fn collect_entries_no_follow(
    root: &Path,
    current: &Path,
    files: &mut BTreeSet<String>,
    dirs: &mut BTreeSet<String>,
) -> Result<(), AirlockFault> {
    let entries = fs::read_dir(current).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            0,
            0,
            0,
            format!("failed to read directory {}: {err}", current.display()),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("directory entry error: {err}"),
            )
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("cannot stat {}: {err}", path.display()),
            )
        })?;
        let rel = path
            .strip_prefix(root)
            .map_err(|_| {
                AirlockFault::new(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    0,
                    "path escaped construct root",
                )
            })?
            .to_string_lossy()
            .replace('\\', "/");

        if meta.file_type().is_symlink() {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("symlink forbidden inside construct directory: {rel}"),
            ));
        }
        if meta.is_dir() {
            dirs.insert(rel);
            collect_entries_no_follow(root, &path, files, dirs)?;
        } else if meta.is_file() {
            files.insert(rel);
        } else {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                0,
                format!("special file forbidden inside construct directory: {rel}"),
            ));
        }
    }
    Ok(())
}

/// Validates raw `src/lib.rs` bytes against the pre-`syn` ASCII/comment gate and strict AST rules
/// for `abi_version` (`1` for Construct ABI v1, `2` for Reflex ABI v2).
/// Returns total visited AST node count on success.
///
/// # Errors
/// Returns [`AirlockFault`] with code `201..=209` and 1-indexed `fault_line`.
pub fn check_source(bytes: &[u8], abi_version: u8) -> Result<usize, AirlockFault> {
    if abi_version != 1 && abi_version != 2 {
        return Err(AirlockFault::new(
            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
            u64::from(abi_version),
            2,
            0,
            format!("unsupported abi_version {abi_version} (expected 1 or 2)"),
        ));
    }
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err(AirlockFault::new(
            ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
            bytes.len() as u64,
            MAX_SOURCE_BYTES as u64,
            0,
            format!(
                "source length {} exceeds maximum {MAX_SOURCE_BYTES} bytes",
                bytes.len()
            ),
        ));
    }

    // Pre-syn raw byte pass: strict ASCII (0x09, 0x0A, 0x20..=0x7E) only.
    // Catches BiDi controls (U+202E), Unicode Tag Block (U+E0001), zero-width chars, and CRLF/control chars.
    let mut line: u32 = 1;
    for &b in bytes {
        if b == b'\n' {
            line = line.saturating_add(1);
            continue;
        }
        if b != b'\t' && !(0x20..=0x7E).contains(&b) {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral,
                u64::from(b),
                0x7E,
                line,
                format!("non-ASCII or disallowed control byte 0x{b:02x}"),
            ));
        }
    }

    let source = std::str::from_utf8(bytes).map_err(|_| {
        AirlockFault::new(
            ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral,
            0,
            0,
            1,
            "source is not valid UTF-8",
        )
    })?;

    // Pre-syn raw comment pass: reject `//` and `/*` unconditionally.
    // In string-free, char-free Rust, neither sequence can validly appear outside comments.
    for (idx, line_str) in source.split('\n').enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if line_str.contains("//") || line_str.contains("/*") {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral,
                0,
                0,
                line_no,
                "comments (// or /*) are forbidden in submitted Construct source",
            ));
        }
    }

    let file = syn::parse_file(source).map_err(|err| {
        AirlockFault::new(
            ArtifactFaultCode::RustSyntaxError,
            0,
            0,
            span_line(err.span()),
            format!("Rust syntax error: {err}"),
        )
    })?;

    // Strict crate-level attribute check: strictly `#![no_std]` and nothing else.
    let mut saw_no_std = false;
    for attr in &file.attrs {
        if matches!(attr.style, AttrStyle::Inner(_)) && is_simple_path_attr(attr, "no_std") {
            if saw_no_std {
                return Err(AirlockFault::new(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    span_line(attr.pound_token.span),
                    "duplicate #![no_std] attribute",
                ));
            }
            saw_no_std = true;
        } else {
            return Err(AirlockFault::new(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                span_line(attr.pound_token.span),
                "only #![no_std] is allowed as a crate-level attribute",
            ));
        }
    }
    if !saw_no_std {
        return Err(AirlockFault::new(
            ArtifactFaultCode::MissingNoStd,
            0,
            1,
            1,
            "missing required #![no_std] crate attribute",
        ));
    }

    let mut visitor = AirlockVisitor::new(abi_version);
    visitor.check_file(&file)?;
    Ok(visitor.ast_nodes)
}

fn span_line(span: Span) -> u32 {
    u32::try_from(span.start().line).unwrap_or(0)
}

fn is_simple_path_attr(attr: &Attribute, expected: &str) -> bool {
    matches!(&attr.meta, Meta::Path(path) if path.is_ident(expected))
}

fn is_unsafe_no_mangle_attr(attr: &Attribute) -> bool {
    if !matches!(attr.style, AttrStyle::Outer) {
        return false;
    }
    let Meta::List(list) = &attr.meta else {
        return false;
    };
    if !list.path.is_ident("unsafe") || !matches!(list.delimiter, MacroDelimiter::Paren(_)) {
        return false;
    }
    syn::parse2::<Ident>(list.tokens.clone()).is_ok_and(|id| id == "no_mangle")
}

fn is_panic_handler_attr(attr: &Attribute) -> bool {
    matches!(attr.style, AttrStyle::Outer) && is_simple_path_attr(attr, "panic_handler")
}

fn is_inline_attr(attr: &Attribute) -> bool {
    matches!(attr.style, AttrStyle::Outer) && is_simple_path_attr(attr, "inline")
}

const FLOAT_OR_SIMD_IDENTS: &[&str] = &[
    "f16", "f32", "f64", "f128", "v128", "i8x16", "i16x8", "i32x4", "i64x2", "u8x16", "u16x8",
    "u32x4", "u64x2", "f32x4", "f64x2", "simd", "simd128",
];

const FORBIDDEN_MACRO_NAMES: &[&str] = &[
    "asm",
    "assert",
    "assert_eq",
    "assert_ne",
    "column",
    "compile_error",
    "concat",
    "concat_bytes",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "file",
    "format_args",
    "global_asm",
    "include",
    "include_bytes",
    "include_str",
    "line",
    "module_path",
    "option_env",
    "panic",
    "stringify",
    "todo",
    "unimplemented",
    "unreachable",
];

struct AirlockVisitor {
    abi_version: u8,
    fault: Option<AirlockFault>,
    ast_nodes: usize,
    in_const_context: bool,
    entrypoint_count: usize,
    panic_handler_count: usize,
    const_ints: BTreeMap<String, u64>,
    type_aliases: BTreeMap<String, Vec<String>>,
    allowed_attr_spans: BTreeSet<(usize, usize)>,
}

impl AirlockVisitor {
    fn new(abi_version: u8) -> Self {
        Self {
            abi_version,
            fault: None,
            ast_nodes: 0,
            in_const_context: false,
            entrypoint_count: 0,
            panic_handler_count: 0,
            const_ints: BTreeMap::new(),
            type_aliases: BTreeMap::new(),
            allowed_attr_spans: BTreeSet::new(),
        }
    }

    const fn expected_entry_name(&self) -> &'static str {
        if self.abi_version == 2 {
            "cz_decide"
        } else {
            "cz_tick"
        }
    }
    fn fail(
        &mut self,
        code: ArtifactFaultCode,
        metric_primary: u64,
        metric_limit: u64,
        line: u32,
        detail: impl Into<String>,
    ) {
        if self.fault.is_none() {
            self.fault = Some(AirlockFault::new(
                code,
                metric_primary,
                metric_limit,
                line,
                detail,
            ));
        }
    }

    fn count_node(&mut self, line: u32) -> bool {
        if self.fault.is_some() {
            return false;
        }
        self.ast_nodes += 1;
        if self.ast_nodes > MAX_AST_NODES {
            self.fail(
                ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                self.ast_nodes as u64,
                MAX_AST_NODES as u64,
                line,
                format!("AST node count exceeded limit of {MAX_AST_NODES}"),
            );
            return false;
        }
        true
    }

    fn mark_attr_allowed(&mut self, attr: &Attribute) {
        let pos = attr.pound_token.span.start();
        self.allowed_attr_spans.insert((pos.line, pos.column));
    }

    fn is_attr_marked_allowed(&self, attr: &Attribute) -> bool {
        let pos = attr.pound_token.span.start();
        self.allowed_attr_spans.contains(&(pos.line, pos.column))
    }

    fn check_file(&mut self, file: &syn::File) -> Result<(), AirlockFault> {
        // First pass: validate top-level item kinds, collect simple integer constants,
        // check entrypoints, and mark strictly allowlisted attributes.
        for item in &file.items {
            if self.fault.is_some() {
                break;
            }
            match item {
                Item::Fn(item_fn) => self.inspect_top_level_fn(item_fn),
                Item::Const(item_const) => {
                    if let Some(val) = eval_const_u64(&item_const.expr, &self.const_ints) {
                        self.const_ints.insert(item_const.ident.to_string(), val);
                    }
                    self.check_no_attrs(&item_const.attrs);
                    self.check_no_generics(
                        &item_const.generics,
                        span_line(item_const.ident.span()),
                    );
                    self.check_static_or_const_type(
                        &item_const.ty,
                        span_line(item_const.ident.span()),
                    );
                }
                Item::Static(item_static) => {
                    self.check_no_attrs(&item_static.attrs);
                    if !matches!(item_static.mutability, StaticMutability::None) {
                        self.fail(
                            ArtifactFaultCode::ForbiddenUnsafeCode,
                            0,
                            0,
                            span_line(item_static.ident.span()),
                            "mutable static items are forbidden",
                        );
                    }
                    self.check_static_or_const_type(
                        &item_static.ty,
                        span_line(item_static.ident.span()),
                    );
                }
                Item::Use(item_use) => {
                    self.check_no_attrs(&item_use.attrs);
                }
                Item::Struct(item_struct) => {
                    self.check_no_attrs(&item_struct.attrs);
                    self.check_no_generics(
                        &item_struct.generics,
                        span_line(item_struct.ident.span()),
                    );
                }
                Item::Enum(item_enum) => {
                    self.check_no_attrs(&item_enum.attrs);
                    self.check_no_generics(&item_enum.generics, span_line(item_enum.ident.span()));
                }
                Item::Impl(item_impl) => {
                    self.check_no_attrs(&item_impl.attrs);
                    if item_impl.unsafety.is_some() {
                        self.fail(
                            ArtifactFaultCode::ForbiddenUnsafeCode,
                            0,
                            0,
                            span_line(item_impl.impl_token.span),
                            "unsafe impl is forbidden",
                        );
                    }
                    if item_impl.trait_.is_some() {
                        self.fail(
                            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                            0,
                            0,
                            span_line(item_impl.impl_token.span),
                            "trait impl blocks are forbidden",
                        );
                    }
                    self.check_no_generics(
                        &item_impl.generics,
                        span_line(item_impl.impl_token.span),
                    );
                    for impl_item in &item_impl.items {
                        match impl_item {
                            ImplItem::Fn(method) => {
                                self.check_helper_fn_attrs(&method.attrs);
                                if matches!(method.sig.safety, Safety::Unsafe(_)) {
                                    self.fail(
                                        ArtifactFaultCode::ForbiddenUnsafeCode,
                                        0,
                                        0,
                                        span_line(method.sig.ident.span()),
                                        "unsafe methods are forbidden",
                                    );
                                }
                                if method.sig.abi.is_some() {
                                    self.fail(
                                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                                        0,
                                        0,
                                        span_line(method.sig.ident.span()),
                                        "extern ABI on impl methods is forbidden",
                                    );
                                }
                                if method.sig.constness.is_some() {
                                    self.fail(
                                        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                                        0,
                                        0,
                                        span_line(method.sig.ident.span()),
                                        "const fn is forbidden",
                                    );
                                }
                                self.check_no_generics(
                                    &method.sig.generics,
                                    span_line(method.sig.ident.span()),
                                );
                            }
                            ImplItem::Const(c) => {
                                self.check_no_attrs(&c.attrs);
                                self.check_no_generics(&c.generics, span_line(c.ident.span()));
                                self.check_static_or_const_type(&c.ty, span_line(c.ident.span()));
                            }
                            ImplItem::Macro(m) => {
                                self.fail(
                                    ArtifactFaultCode::ForbiddenMacroOrInclude,
                                    0,
                                    0,
                                    span_line(m.mac.bang_token.span),
                                    "macros are forbidden",
                                );
                            }
                            _ => {
                                self.fail(
                                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                                    0,
                                    0,
                                    span_line(item_impl.impl_token.span),
                                    "disallowed impl item",
                                );
                            }
                        }
                    }
                }
                Item::Type(item_type) => {
                    self.check_no_attrs(&item_type.attrs);
                    self.check_no_generics(&item_type.generics, span_line(item_type.ident.span()));
                    let mut refs = Vec::new();
                    collect_type_idents(&item_type.ty, &mut refs);
                    self.type_aliases.insert(item_type.ident.to_string(), refs);
                }
                Item::Macro(m) => {
                    self.fail(
                        ArtifactFaultCode::ForbiddenMacroOrInclude,
                        0,
                        0,
                        span_line(m.mac.bang_token.span),
                        "item macros are forbidden",
                    );
                }
                Item::ForeignMod(fm) => {
                    self.fail(
                        ArtifactFaultCode::ForbiddenUnsafeCode,
                        0,
                        0,
                        span_line(fm.abi.extern_token.span),
                        "extern blocks are forbidden",
                    );
                }
                Item::Trait(t) => {
                    let code = if t.unsafety.is_some() {
                        ArtifactFaultCode::ForbiddenUnsafeCode
                    } else {
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest
                    };
                    self.fail(
                        code,
                        0,
                        0,
                        span_line(t.ident.span()),
                        "trait definitions are forbidden",
                    );
                }
                Item::Mod(m) => {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        span_line(m.ident.span()),
                        "mod items are forbidden",
                    );
                }
                Item::ExternCrate(ec) => {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        span_line(ec.ident.span()),
                        "extern crate items are forbidden",
                    );
                }
                Item::Union(u) => {
                    self.fail(
                        ArtifactFaultCode::ForbiddenUnsafeCode,
                        0,
                        0,
                        span_line(u.ident.span()),
                        "union definitions are forbidden",
                    );
                }
                _ => {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        1,
                        "disallowed top-level item",
                    );
                }
            }
        }

        if let Some(fault) = self.fault.clone() {
            return Err(fault);
        }

        // Check type alias chain depth to block exponential nested-tuple bombs (type T28 = (T27, T27)).
        self.check_type_alias_depths();
        if let Some(fault) = self.fault.clone() {
            return Err(fault);
        }

        // Full recursive AST traversal.
        for item in &file.items {
            if self.fault.is_some() {
                break;
            }
            self.visit_item(item);
        }

        if let Some(fault) = self.fault.clone() {
            return Err(fault);
        }

        if self.entrypoint_count != 1 {
            let msg = if self.abi_version == 2 {
                "exactly one #[unsafe(no_mangle)] pub extern \"C\" fn cz_decide() -> i64 entrypoint is required"
            } else {
                "exactly one #[unsafe(no_mangle)] pub extern \"C\" fn cz_tick() entrypoint is required"
            };
            return Err(AirlockFault::new(
                ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                self.entrypoint_count as u64,
                1,
                1,
                msg,
            ));
        }
        if self.panic_handler_count != 1 {
            return Err(AirlockFault::new(
                ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                self.panic_handler_count as u64,
                1,
                1,
                "exactly one #[panic_handler] function is required",
            ));
        }

        Ok(())
    }

    fn inspect_top_level_fn(&mut self, item_fn: &ItemFn) {
        let line = span_line(item_fn.sig.ident.span());
        if matches!(item_fn.sig.safety, Safety::Unsafe(_)) {
            self.fail(
                ArtifactFaultCode::ForbiddenUnsafeCode,
                0,
                0,
                line,
                "unsafe fn is forbidden",
            );
            return;
        }
        if item_fn.sig.constness.is_some() {
            self.fail(
                ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                0,
                0,
                line,
                "const fn is forbidden",
            );
            return;
        }
        if item_fn.sig.asyncness.is_some() {
            self.fail(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                line,
                "async fn is forbidden",
            );
            return;
        }
        self.check_no_generics(&item_fn.sig.generics, line);

        let has_no_mangle = item_fn.attrs.iter().any(is_unsafe_no_mangle_attr);
        let has_panic_handler = item_fn.attrs.iter().any(is_panic_handler_attr);

        if has_no_mangle && has_panic_handler {
            self.fail(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                line,
                "function cannot carry both #[unsafe(no_mangle)] and #[panic_handler]",
            );
            return;
        }

        let expected_entry = self.expected_entry_name();
        if has_no_mangle || item_fn.sig.ident == "cz_tick" || item_fn.sig.ident == "cz_decide" {
            let valid_return = if self.abi_version == 2 {
                is_i64_return(&item_fn.sig.output)
            } else {
                matches!(item_fn.sig.output, ReturnType::Default)
            };
            if !has_no_mangle
                || item_fn.sig.ident != expected_entry
                || !matches!(item_fn.vis, Visibility::Public(_))
                || !is_c_abi(item_fn.sig.abi.as_ref())
                || !item_fn.sig.inputs.is_empty()
                || !valid_return
            {
                let msg = if self.abi_version == 2 {
                    "#[unsafe(no_mangle)] is allowed strictly on `pub extern \"C\" fn cz_decide() -> i64`"
                } else {
                    "#[unsafe(no_mangle)] is allowed strictly on `pub extern \"C\" fn cz_tick()`"
                };
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    line,
                    msg,
                );
                return;
            }
            for attr in &item_fn.attrs {
                if is_unsafe_no_mangle_attr(attr) || is_inline_attr(attr) {
                    self.mark_attr_allowed(attr);
                } else {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        span_line(attr.pound_token.span),
                        format!("forbidden attribute on {expected_entry}"),
                    );
                    return;
                }
            }
            self.entrypoint_count += 1;
            return;
        }

        if has_panic_handler {
            if item_fn.sig.abi.is_some()
                || item_fn.sig.inputs.len() != 1
                || !is_panic_info_arg(&item_fn.sig.inputs[0])
                || !is_never_return(&item_fn.sig.output)
            {
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    line,
                    "#[panic_handler] must take (&core::panic::PanicInfo) and return !",
                );
                return;
            }
            for attr in &item_fn.attrs {
                if is_panic_handler_attr(attr) || is_inline_attr(attr) {
                    self.mark_attr_allowed(attr);
                } else {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        span_line(attr.pound_token.span),
                        "forbidden attribute on panic handler",
                    );
                    return;
                }
            }
            self.panic_handler_count += 1;
            return;
        }

        // Regular helper function: no extern ABI, only optional #[inline].
        if item_fn.sig.abi.is_some() {
            self.fail(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                line,
                "extern ABI is allowed only on pub extern \"C\" fn cz_tick()",
            );
            return;
        }
        self.check_helper_fn_attrs(&item_fn.attrs);
    }

    fn check_helper_fn_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if is_inline_attr(attr) {
                self.mark_attr_allowed(attr);
            } else {
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    span_line(attr.pound_token.span),
                    "only #[inline] is allowed on helper functions",
                );
                return;
            }
        }
    }

    fn check_no_attrs(&mut self, attrs: &[Attribute]) {
        if let Some(attr) = attrs.first() {
            self.fail(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                span_line(attr.pound_token.span),
                "attributes are forbidden on this item",
            );
        }
    }

    fn check_no_generics(&mut self, generics: &Generics, line: u32) {
        if !generics.params.is_empty() || generics.where_clause.is_some() {
            self.fail(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                generics.params.len() as u64,
                0,
                line,
                "generic parameters and where clauses are forbidden",
            );
        }
    }

    fn check_static_or_const_type(&mut self, ty: &Type, line: u32) {
        if let Some(size) = estimate_type_bytes(ty, &self.const_ints, 0)
            && size > MAX_STATIC_ARRAY_BYTES as u64
        {
            self.fail(
                ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                size,
                MAX_STATIC_ARRAY_BYTES as u64,
                line,
                format!(
                    "static/const array size {size} bytes exceeds limit {MAX_STATIC_ARRAY_BYTES}"
                ),
            );
        }
    }

    fn check_type_alias_depths(&mut self) {
        for name in self.type_aliases.keys().cloned().collect::<Vec<_>>() {
            let mut visiting = BTreeSet::new();
            let depth = compute_alias_depth(&name, &self.type_aliases, &mut visiting);
            if depth > MAX_TYPE_DEPTH {
                self.fail(
                    ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                    depth as u64,
                    MAX_TYPE_DEPTH as u64,
                    1,
                    format!("type alias {name:?} exceeds nesting depth {MAX_TYPE_DEPTH}"),
                );
                return;
            }
        }
    }

    fn check_path_segments(&mut self, segments: &[String], line: u32) {
        let Some(first) = segments.first().map(String::as_str) else {
            return;
        };

        // Check forbidden core macro references before generic segment checks so `core::stringify`
        // reports ForbiddenMacroOrInclude (204).
        if first == "core" && segments.len() == 2 {
            let name = segments[1].as_str();
            if FORBIDDEN_MACRO_NAMES.contains(&name) {
                self.fail(
                    ArtifactFaultCode::ForbiddenMacroOrInclude,
                    0,
                    0,
                    line,
                    format!("importing or referencing macro `core::{name}` is forbidden"),
                );
                return;
            }
        }

        let is_exact_wasm_unreachable = segments.len() == 4
            && segments[0] == "core"
            && segments[1] == "arch"
            && segments[2] == "wasm32"
            && segments[3] == "unreachable";
        let is_exact_abi_v2_cell = self.abi_version == 2
            && segments.len() == 2
            && segments[0] == "cz_abi_v2"
            && segments[1] == "cell";

        // Scan EVERY path segment to close any aliasing or qualified-path bypass (`R1-04`).
        for seg in segments {
            let s = seg.as_str();
            if s == "std" || s == "alloc" {
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    line,
                    format!("references to `{s}` are forbidden"),
                );
                return;
            }
            if FLOAT_OR_SIMD_IDENTS.contains(&s) {
                self.fail(
                    ArtifactFaultCode::ForbiddenFloatOrSimdSyntax,
                    0,
                    0,
                    line,
                    format!("float or SIMD identifier `{s}` is forbidden"),
                );
                return;
            }
            if matches!(
                s,
                "ptr" | "ffi" | "zeroed" | "uninitialized" | "unreachable_unchecked"
            ) || s.starts_with("transmute")
            {
                self.fail(
                    ArtifactFaultCode::ForbiddenUnsafeCode,
                    0,
                    0,
                    line,
                    format!("unsafe path segment `{s}` is forbidden"),
                );
                return;
            }
            if matches!(s, "Location" | "memory_grow" | "memory_size") {
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    line,
                    format!("disallowed path segment `{s}` is forbidden"),
                );
                return;
            }
            if (s == "arch" || s == "wasm32") && !is_exact_wasm_unreachable {
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    line,
                    "only core::arch::wasm32::unreachable is allowed under core::arch",
                );
                return;
            }
            if self.abi_version == 2 {
                if s == "cz_abi_v1" {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        line,
                        "cross-ABI reference to `cz_abi_v1` is forbidden in ABI v2",
                    );
                    return;
                }
                if matches!(
                    s,
                    "sync" | "atomic" | "UnsafeCell" | "Cell" | "RefCell" | "OnceCell" | "OnceLock"
                ) || s.starts_with("Atomic")
                {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        line,
                        format!("interior mutability/atomic segment `{s}` is forbidden in ABI v2"),
                    );
                    return;
                }
                if s == "cell" && segments.len() >= 2 && !is_exact_abi_v2_cell {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        line,
                        "interior mutability module `cell` is forbidden in ABI v2",
                    );
                    return;
                }
            } else if s == "cz_abi_v2" {
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    line,
                    "cross-ABI reference to `cz_abi_v2` is forbidden in ABI v1",
                );
                return;
            }
        }
    }

    fn check_use_tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        if self.fault.is_some() {
            return;
        }
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.check_use_tree(prefix, &p.tree);
                prefix.pop();
            }
            UseTree::Name(n) => {
                prefix.push(n.ident.to_string());
                self.check_path_segments(prefix, span_line(n.ident.span()));
                prefix.pop();
            }
            UseTree::Rename(r) => {
                prefix.push(r.ident.to_string());
                self.check_path_segments(prefix, span_line(r.ident.span()));
                prefix.pop();
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    span_line(r.as_token.span),
                    "renaming imports (`use ... as ...`) is forbidden",
                );
            }
            UseTree::Glob(g) => {
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    span_line(g.star_token.span),
                    "glob imports (`use ...::*`) are forbidden",
                );
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.check_use_tree(prefix, item);
                }
            }
        }
    }

    fn check_type_depth(&mut self, ty: &Type, depth: usize, line: u32) {
        if self.fault.is_some() {
            return;
        }
        if depth > MAX_TYPE_DEPTH {
            self.fail(
                ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                depth as u64,
                MAX_TYPE_DEPTH as u64,
                line,
                format!("type nesting depth exceeded limit {MAX_TYPE_DEPTH}"),
            );
            return;
        }
        match ty {
            Type::Tuple(t) => {
                if t.elems.len() > MAX_TUPLE_ELEMENTS {
                    self.fail(
                        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                        t.elems.len() as u64,
                        MAX_TUPLE_ELEMENTS as u64,
                        line,
                        format!(
                            "tuple length {} exceeds limit {MAX_TUPLE_ELEMENTS}",
                            t.elems.len()
                        ),
                    );
                    return;
                }
                for elem in &t.elems {
                    self.check_type_depth(elem, depth + 1, line);
                }
            }
            Type::Array(a) => {
                self.check_type_depth(&a.elem, depth + 1, line);
            }
            Type::Reference(r) => {
                self.check_type_depth(&r.elem, depth + 1, line);
            }
            Type::Slice(s) => {
                self.check_type_depth(&s.elem, depth + 1, line);
            }
            Type::Paren(p) => {
                self.check_type_depth(&p.elem, depth + 1, line);
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for AirlockVisitor {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if !self.count_node(span_line(attr.pound_token.span)) {
            return;
        }
        if !self.is_attr_marked_allowed(attr) {
            self.fail(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                0,
                0,
                span_line(attr.pound_token.span),
                "disallowed attribute",
            );
        }
    }

    fn visit_ident(&mut self, ident: &'ast Ident) {
        let line = span_line(ident.span());
        if !self.count_node(line) {
            return;
        }
        let name = ident.to_string();
        if name.len() > MAX_IDENT_LEN {
            self.fail(
                ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                name.len() as u64,
                MAX_IDENT_LEN as u64,
                line,
                format!(
                    "identifier `{name}` length {} exceeds limit {MAX_IDENT_LEN}",
                    name.len()
                ),
            );
            return;
        }
        if FLOAT_OR_SIMD_IDENTS.contains(&name.as_str()) {
            self.fail(
                ArtifactFaultCode::ForbiddenFloatOrSimdSyntax,
                0,
                0,
                line,
                format!("float or SIMD identifier `{name}` is forbidden"),
            );
        }
    }

    fn visit_lit(&mut self, lit: &'ast Lit) {
        let line = span_line(lit.span());
        if !self.count_node(line) {
            return;
        }
        match lit {
            Lit::Str(_) | Lit::ByteStr(_) | Lit::CStr(_) | Lit::Byte(_) | Lit::Char(_) => {
                self.fail(
                    ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral,
                    0,
                    0,
                    line,
                    "string, byte, cstr, and char literals are forbidden",
                );
            }
            Lit::Float(_) => {
                self.fail(
                    ArtifactFaultCode::ForbiddenFloatOrSimdSyntax,
                    0,
                    0,
                    line,
                    "floating-point literals are forbidden",
                );
            }
            Lit::Int(_) | Lit::Bool(_) => {}
            _ => {
                self.fail(
                    ArtifactFaultCode::ForbiddenStringOrCommentOrLiteral,
                    0,
                    0,
                    line,
                    "unsupported literal kind",
                );
            }
        }
    }

    fn visit_item_use(&mut self, item_use: &'ast ItemUse) {
        let line = span_line(item_use.use_token.span);
        if !self.count_node(line) {
            return;
        }
        let mut prefix = Vec::new();
        self.check_use_tree(&mut prefix, &item_use.tree);
        visit::visit_item_use(self, item_use);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        let line = path
            .segments
            .first()
            .map_or(1, |s| span_line(s.ident.span()));
        if !self.count_node(line) {
            return;
        }
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        self.check_path_segments(&segments, line);
        visit::visit_path(self, path);
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if !self.count_node(span_line(node.ident.span())) {
            return;
        }
        let prev = self.in_const_context;
        self.in_const_context = true;
        visit::visit_item_const(self, node);
        self.in_const_context = prev;
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if !self.count_node(span_line(node.ident.span())) {
            return;
        }
        let prev = self.in_const_context;
        self.in_const_context = true;
        visit::visit_item_static(self, node);
        self.in_const_context = prev;
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if !self.count_node(span_line(node.sig.ident.span())) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if !self.count_node(span_line(node.ident.span())) {
            return;
        }
        visit::visit_item_type(self, node);
    }

    fn visit_item_macro(&mut self, m: &'ast syn::ItemMacro) {
        self.fail(
            ArtifactFaultCode::ForbiddenMacroOrInclude,
            0,
            0,
            span_line(m.mac.bang_token.span),
            "item macros are forbidden",
        );
    }

    fn visit_expr_macro(&mut self, m: &'ast syn::ExprMacro) {
        self.fail(
            ArtifactFaultCode::ForbiddenMacroOrInclude,
            0,
            0,
            span_line(m.mac.bang_token.span),
            "expression macros are forbidden",
        );
    }

    fn visit_stmt_macro(&mut self, m: &'ast syn::StmtMacro) {
        self.fail(
            ArtifactFaultCode::ForbiddenMacroOrInclude,
            0,
            0,
            span_line(m.mac.bang_token.span),
            "statement macros are forbidden",
        );
    }

    fn visit_type_macro(&mut self, m: &'ast syn::TypeMacro) {
        self.fail(
            ArtifactFaultCode::ForbiddenMacroOrInclude,
            0,
            0,
            span_line(m.mac.bang_token.span),
            "type macros are forbidden",
        );
    }

    fn visit_impl_item_macro(&mut self, m: &'ast syn::ImplItemMacro) {
        self.fail(
            ArtifactFaultCode::ForbiddenMacroOrInclude,
            0,
            0,
            span_line(m.mac.bang_token.span),
            "impl item macros are forbidden",
        );
    }

    fn visit_trait_item_macro(&mut self, m: &'ast syn::TraitItemMacro) {
        self.fail(
            ArtifactFaultCode::ForbiddenMacroOrInclude,
            0,
            0,
            span_line(m.mac.bang_token.span),
            "trait item macros are forbidden",
        );
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if !self.count_node(expr_line(expr)) {
            return;
        }
        match expr {
            Expr::Unsafe(u) => {
                self.fail(
                    ArtifactFaultCode::ForbiddenUnsafeCode,
                    0,
                    0,
                    span_line(u.unsafe_token.span),
                    "unsafe blocks are forbidden",
                );
                return;
            }
            Expr::Const(c) => {
                let prev = self.in_const_context;
                self.in_const_context = true;
                visit::visit_expr_const(self, c);
                self.in_const_context = prev;
                return;
            }
            Expr::Loop(l) if self.in_const_context => {
                self.fail(
                    ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                    0,
                    0,
                    span_line(l.loop_token.span),
                    "loops inside const/static contexts are forbidden",
                );
                return;
            }
            Expr::While(w) if self.in_const_context => {
                self.fail(
                    ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                    0,
                    0,
                    span_line(w.while_token.span),
                    "while loops inside const/static contexts are forbidden",
                );
                return;
            }
            Expr::ForLoop(f) if self.in_const_context => {
                self.fail(
                    ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                    0,
                    0,
                    span_line(f.for_token.span),
                    "for loops inside const/static contexts are forbidden",
                );
                return;
            }
            Expr::Array(arr) => {
                if arr.elems.len() > MAX_ARRAY_ELEMENTS {
                    self.fail(
                        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                        arr.elems.len() as u64,
                        MAX_ARRAY_ELEMENTS as u64,
                        expr_line(expr),
                        format!(
                            "array literal length {} exceeds limit {MAX_ARRAY_ELEMENTS}",
                            arr.elems.len()
                        ),
                    );
                    return;
                }
            }
            Expr::Repeat(rep) => match eval_const_u64(&rep.len, &self.const_ints) {
                Some(len) if len <= MAX_ARRAY_ELEMENTS as u64 => {}
                Some(len) => {
                    self.fail(
                        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                        len,
                        MAX_ARRAY_ELEMENTS as u64,
                        expr_line(expr),
                        format!("array repeat length {len} exceeds limit {MAX_ARRAY_ELEMENTS}"),
                    );
                    return;
                }
                None => {
                    self.fail(
                        ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                        0,
                        MAX_ARRAY_ELEMENTS as u64,
                        expr_line(expr),
                        "array repeat length must be a simple bounded integer constant <= 256",
                    );
                    return;
                }
            },
            Expr::Async(a) => {
                self.fail(
                    ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                    0,
                    0,
                    span_line(a.async_token.span),
                    "async blocks are forbidden",
                );
                return;
            }
            _ => {}
        }
        visit::visit_expr(self, expr);
    }

    fn visit_type(&mut self, ty: &'ast Type) {
        let line = type_line(ty);
        if !self.count_node(line) {
            return;
        }
        match ty {
            Type::Ptr(p) => {
                self.fail(
                    ArtifactFaultCode::ForbiddenUnsafeCode,
                    0,
                    0,
                    span_line(p.star_token.span),
                    "raw pointer types are forbidden",
                );
                return;
            }
            Type::FnPtr(bf) => {
                if bf.unsafety.is_some() || bf.abi.is_some() {
                    self.fail(
                        ArtifactFaultCode::ForbiddenUnsafeCode,
                        0,
                        0,
                        span_line(bf.fn_token.span),
                        "unsafe or extern function pointer types are forbidden",
                    );
                    return;
                }
            }
            Type::Array(arr) => {
                match eval_const_u64(&arr.len, &self.const_ints) {
                    Some(len) if len <= MAX_ARRAY_ELEMENTS as u64 => {}
                    Some(len) => {
                        self.fail(
                            ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                            len,
                            MAX_ARRAY_ELEMENTS as u64,
                            line,
                            format!("array type length {len} exceeds limit {MAX_ARRAY_ELEMENTS}"),
                        );
                        return;
                    }
                    None => {
                        self.fail(
                            ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                            0,
                            MAX_ARRAY_ELEMENTS as u64,
                            line,
                            "array type length must be a simple bounded integer constant <= 256",
                        );
                        return;
                    }
                }
                self.check_type_depth(ty, 0, line);
            }
            Type::Tuple(_) => {
                self.check_type_depth(ty, 0, line);
            }
            _ => {}
        }
        visit::visit_type(self, ty);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if !self.count_node(1) {
            return;
        }
        if let Stmt::Item(item) = stmt {
            match item {
                Item::Const(c) => {
                    self.check_no_attrs(&c.attrs);
                    self.check_no_generics(&c.generics, span_line(c.ident.span()));
                    self.check_static_or_const_type(&c.ty, span_line(c.ident.span()));
                }
                Item::Static(s) => {
                    self.check_no_attrs(&s.attrs);
                    if !matches!(s.mutability, StaticMutability::None) {
                        self.fail(
                            ArtifactFaultCode::ForbiddenUnsafeCode,
                            0,
                            0,
                            span_line(s.ident.span()),
                            "mutable static items are forbidden",
                        );
                        return;
                    }
                    self.check_static_or_const_type(&s.ty, span_line(s.ident.span()));
                }
                Item::Use(u) => self.check_no_attrs(&u.attrs),
                Item::Fn(f) => {
                    if matches!(f.sig.safety, Safety::Unsafe(_)) {
                        self.fail(
                            ArtifactFaultCode::ForbiddenUnsafeCode,
                            0,
                            0,
                            span_line(f.sig.ident.span()),
                            "unsafe fn is forbidden",
                        );
                        return;
                    }
                    if f.sig.abi.is_some() {
                        self.fail(
                            ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                            0,
                            0,
                            span_line(f.sig.ident.span()),
                            "nested extern fn is forbidden",
                        );
                        return;
                    }
                    if f.sig.constness.is_some() {
                        self.fail(
                            ArtifactFaultCode::MissingRequiredEntrypointOrDosCap,
                            0,
                            0,
                            span_line(f.sig.ident.span()),
                            "const fn is forbidden",
                        );
                        return;
                    }
                    self.check_no_generics(&f.sig.generics, span_line(f.sig.ident.span()));
                    self.check_helper_fn_attrs(&f.attrs);
                }
                Item::Macro(m) => {
                    self.fail(
                        ArtifactFaultCode::ForbiddenMacroOrInclude,
                        0,
                        0,
                        span_line(m.mac.bang_token.span),
                        "nested macros are forbidden",
                    );
                    return;
                }
                _ => {
                    self.fail(
                        ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                        0,
                        0,
                        1,
                        "disallowed nested item inside function body",
                    );
                    return;
                }
            }
        }
        visit::visit_stmt(self, stmt);
    }

    fn visit_pat(&mut self, pat: &'ast Pat) {
        if !self.count_node(1) {
            return;
        }
        if let Pat::Macro(m) = pat {
            self.fail(
                ArtifactFaultCode::ForbiddenMacroOrInclude,
                0,
                0,
                span_line(m.mac.bang_token.span),
                "pattern macros are forbidden",
            );
            return;
        }
        visit::visit_pat(self, pat);
    }

    fn visit_generics(&mut self, generics: &'ast Generics) {
        if !generics.params.is_empty() || generics.where_clause.is_some() {
            self.fail(
                ArtifactFaultCode::ForbiddenAttributeOrItemOrManifest,
                generics.params.len() as u64,
                0,
                1,
                "generic parameters are forbidden",
            );
            return;
        }
        visit::visit_generics(self, generics);
    }
}

fn is_c_abi(abi: Option<&syn::Abi>) -> bool {
    let Some(abi) = abi else {
        return false;
    };
    match &abi.name {
        Some(lit) => lit.value() == "C",
        None => false,
    }
}

fn is_panic_info_arg(arg: &FnArg) -> bool {
    let FnArg::Typed(pat_type) = arg else {
        return false;
    };
    let Type::Reference(ty_ref) = &*pat_type.ty else {
        return false;
    };
    if ty_ref.mutability.is_some() {
        return false;
    }
    let Type::Path(ty_path) = &*ty_ref.elem else {
        return false;
    };
    ty_path
        .path
        .segments
        .last()
        .is_some_and(|seg| seg.ident == "PanicInfo")
}

fn is_never_return(output: &ReturnType) -> bool {
    matches!(output, ReturnType::Type(_, ty) if matches!(&**ty, Type::Never(_)))
}

fn is_i64_return(output: &ReturnType) -> bool {
    let ReturnType::Type(_, ty) = output else {
        return false;
    };
    let Type::Path(ty_path) = &**ty else {
        return false;
    };
    ty_path.qself.is_none() && ty_path.path.is_ident("i64")
}

fn eval_const_u64(expr: &Expr, const_ints: &BTreeMap<String, u64>) -> Option<u64> {
    match expr {
        Expr::Lit(expr_lit) => match &expr_lit.lit {
            Lit::Int(li) => li.base10_parse::<u64>().ok(),
            _ => None,
        },
        Expr::Paren(p) => eval_const_u64(&p.expr, const_ints),
        Expr::Group(g) => eval_const_u64(&g.expr, const_ints),
        Expr::Path(p) => {
            if p.qself.is_none() && p.path.segments.len() == 1 {
                const_ints
                    .get(&p.path.segments[0].ident.to_string())
                    .copied()
            } else {
                None
            }
        }
        Expr::Unary(u) => match u.op {
            UnOp::Not(_) => None,
            _ => None,
        },
        Expr::Binary(b) => {
            let lhs = eval_const_u64(&b.left, const_ints)?;
            let rhs = eval_const_u64(&b.right, const_ints)?;
            match b.op {
                BinOp::Add(_) => lhs.checked_add(rhs),
                BinOp::Sub(_) => lhs.checked_sub(rhs),
                BinOp::Mul(_) => lhs.checked_mul(rhs),
                BinOp::Div(_) => lhs.checked_div(rhs),
                BinOp::Shl(_) => u32::try_from(rhs).ok().and_then(|s| lhs.checked_shl(s)),
                BinOp::Shr(_) => u32::try_from(rhs).ok().and_then(|s| lhs.checked_shr(s)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn estimate_type_bytes(ty: &Type, const_ints: &BTreeMap<String, u64>, depth: usize) -> Option<u64> {
    if depth > 8 {
        return Some(u64::MAX);
    }
    match ty {
        Type::Array(arr) => {
            let len = eval_const_u64(&arr.len, const_ints).unwrap_or(u64::MAX);
            let elem = estimate_type_bytes(&arr.elem, const_ints, depth + 1).unwrap_or(8);
            Some(len.saturating_mul(elem))
        }
        Type::Tuple(t) => {
            let mut sum = 0_u64;
            for elem in &t.elems {
                sum = sum
                    .saturating_add(estimate_type_bytes(elem, const_ints, depth + 1).unwrap_or(8));
            }
            Some(sum)
        }
        Type::Path(p) => {
            let last = p.path.segments.last()?.ident.to_string();
            let bytes = match last.as_str() {
                "bool" | "u8" | "i8" | "AtomicBool" | "AtomicU8" | "AtomicI8" => 1,
                "u16" | "i16" | "AtomicU16" | "AtomicI16" => 2,
                "u32" | "i32" | "usize" | "isize" | "AtomicU32" | "AtomicI32" | "AtomicUsize"
                | "AtomicIsize" => 4,
                "u64" | "i64" | "AtomicU64" | "AtomicI64" => 8,
                "u128" | "i128" => 16,
                _ => 8,
            };
            Some(bytes)
        }
        _ => Some(8),
    }
}

fn collect_type_idents(ty: &Type, out: &mut Vec<String>) {
    match ty {
        Type::Path(p) => {
            if let Some(last) = p.path.segments.last() {
                out.push(last.ident.to_string());
            }
        }
        Type::Tuple(t) => {
            for elem in &t.elems {
                collect_type_idents(elem, out);
            }
        }
        Type::Array(a) => collect_type_idents(&a.elem, out),
        Type::Reference(r) => collect_type_idents(&r.elem, out),
        Type::Slice(s) => collect_type_idents(&s.elem, out),
        Type::Paren(p) => collect_type_idents(&p.elem, out),
        _ => {}
    }
}

fn compute_alias_depth(
    name: &str,
    aliases: &BTreeMap<String, Vec<String>>,
    visiting: &mut BTreeSet<String>,
) -> usize {
    if !visiting.insert(name.to_string()) {
        return MAX_TYPE_DEPTH + 1;
    }
    let mut best = 1;
    if let Some(refs) = aliases.get(name) {
        for r in refs {
            if aliases.contains_key(r) {
                best = best.max(1 + compute_alias_depth(r, aliases, visiting));
            }
        }
    }
    visiting.remove(name);
    best
}

fn expr_line(expr: &Expr) -> u32 {
    match expr {
        Expr::Lit(e) => span_line(e.lit.span()),
        Expr::Path(e) => e
            .path
            .segments
            .first()
            .map_or(1, |s| span_line(s.ident.span())),
        Expr::Unsafe(e) => span_line(e.unsafe_token.span),
        Expr::Loop(e) => span_line(e.loop_token.span),
        Expr::While(e) => span_line(e.while_token.span),
        Expr::ForLoop(e) => span_line(e.for_token.span),
        Expr::Macro(e) => span_line(e.mac.bang_token.span),
        Expr::Array(e) => span_line(e.bracket_token.span.open()),
        Expr::Repeat(e) => span_line(e.bracket_token.span.open()),
        Expr::Const(e) => span_line(e.const_token.span),
        _ => 1,
    }
}

fn type_line(ty: &Type) -> u32 {
    match ty {
        Type::Path(t) => t
            .path
            .segments
            .first()
            .map_or(1, |s| span_line(s.ident.span())),
        Type::Array(t) => span_line(t.bracket_token.span.open()),
        Type::Tuple(t) => span_line(t.paren_token.span.open()),
        Type::Ptr(t) => span_line(t.star_token.span),
        Type::FnPtr(t) => span_line(t.fn_token.span),
        _ => 1,
    }
}

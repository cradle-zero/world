//! Construct ABI v1 and Reflex Cortex ABI v2 static checks. A module passes only if every rule
//! holds.
//!
//! Enforces 100% 13-section parity (sections `0..=12`) with `cz_engine::vm`.

use std::collections::BTreeSet;

use wasmparser::{
    ConstExpr, DataKind, ElementKind, ExternalKind, Operator, Parser, Payload, RefType, TypeRef,
    ValType, Validator, WasmFeatures,
};

/// Import module every v1 Construct host call comes from.
pub const ABI_V1_MODULE: &str = "cz_v1";
/// Import module every v2 Reflex host call comes from. Disjoint from `cz_v1`.
pub const ABI_V2_MODULE: &str = "cz_v2";
/// Linear memory ceiling, in 64 KiB pages.
pub const MEMORY_PAGE_LIMIT: u64 = 2;
/// Largest module accepted, in bytes.
pub const MODULE_BYTE_LIMIT: usize = 65_536;

/// Structural caps synchronized with `cz_engine::vm` and `wasmi::EnforcedLimits::strict()`.
pub const MAX_TYPES: u32 = 64;
pub const MAX_PARAMS: usize = 32;
pub const MAX_RESULTS: usize = 32;
pub const MAX_IMPORTS: u32 = 8;
pub const MAX_FUNCTIONS: u32 = 128;
pub const MAX_TABLES: u32 = 1;
pub const MAX_TABLE_ELEMENTS: u64 = 64;
pub const MAX_MEMORIES: u32 = 1;
pub const MAX_GLOBALS: u32 = 64;
pub const MAX_EXPORTS: u32 = 16;
/// Maximum UTF-8 byte length of an exported global name.
pub const MAX_EXPORT_GLOBAL_NAME_BYTES: usize = 64;
pub const MAX_ELEMENT_SEGMENTS: u32 = 1_000;
pub const MAX_DATA_SEGMENTS: u32 = 1_000;
pub const MAX_LOCALS_PER_FUNCTION: u32 = 256;
pub const MAX_TOTAL_LOCALS: u32 = 2_048;
pub const MIN_AVG_BYTES_REQ_FUNCS_BYTES: u32 = 1_000;
pub const MIN_AVG_BYTES_PER_FUNCTION: u32 = 40;

/// Host calls a v1 Construct may import: (name, params, result).
const IMPORTS_V1: &[(&str, &[ValType], &[ValType])] = &[
    ("cz_v1_sense", &[ValType::I32], &[ValType::I64]),
    ("cz_v1_draw_joules", &[ValType::I64], &[ValType::I64]),
    ("cz_v1_emit_wave", &[ValType::I64], &[ValType::I32]),
];

/// Host calls a v2 Reflex brain may import: (name, params, result).
const IMPORTS_V2: &[(&str, &[ValType], &[ValType])] = &[
    ("cz_v2_vital", &[ValType::I32], &[ValType::I64]),
    (
        "cz_v2_radar",
        &[ValType::I32, ValType::I32, ValType::I32],
        &[ValType::I64],
    ),
    (
        "cz_v2_cell",
        &[ValType::I32, ValType::I32, ValType::I32],
        &[ValType::I64],
    ),
    ("cz_v2_scratch_read", &[ValType::I32], &[ValType::I64]),
    (
        "cz_v2_scratch_write",
        &[ValType::I32, ValType::I64],
        &[ValType::I32],
    ),
];

/// ABI version selector for static binary validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiVersion {
    V1,
    V2,
}

/// Integer-only WebAssembly subset matching `cz_engine::vm::sandboxed_config()`:
/// `MUTABLE_GLOBAL | MULTI_VALUE | SIGN_EXTENSION | BULK_MEMORY` (no floats, no SIMD,
/// no saturating float-to-int, no reference types, no GC types, no extended-const, no memory64,
/// no threads or atomics).
#[must_use]
pub fn allowed_features() -> WasmFeatures {
    WasmFeatures::WASM2
        .difference(WasmFeatures::FLOATS)
        .difference(WasmFeatures::SIMD)
        .difference(WasmFeatures::SATURATING_FLOAT_TO_INT)
        .difference(WasmFeatures::REFERENCE_TYPES)
        .difference(WasmFeatures::GC_TYPES)
}

fn is_allowed_val_type(ty: ValType) -> bool {
    matches!(ty, ValType::I32 | ValType::I64)
}

fn is_i32_const_expr(expr: &ConstExpr<'_>) -> bool {
    let mut reader = expr.get_operators_reader();
    matches!(reader.read(), Ok(Operator::I32Const { .. }))
        && matches!(reader.read(), Ok(Operator::End))
        && reader.eof()
}

/// Checks a module against Construct ABI v1. `manifest_page_limit` is the manifest's
/// `memory_page_limit` (`1..=2`).
///
/// # Errors
/// Returns every rule the module breaks, tagged with `(401)`..`(406)`.
pub fn check(bytes: &[u8], manifest_page_limit: u64) -> Result<(), Vec<String>> {
    check_for_abi(bytes, manifest_page_limit, AbiVersion::V1)
}

/// Checks a module against Reflex Cortex ABI v2. `manifest_page_limit` is the manifest's
/// `memory_page_limit` (`1..=2`).
///
/// Enforces 100% 13-section parity with `cz_engine::vm::validate_reflex_v2`, including
/// unconditional bans on custom sections (`402`), passive/declarative element segments,
/// passive data segments, Section 12 `DataCount` (`403`), any mutable global other than
/// `global 0: mut i32` regardless of export status (`404`), cross-ABI `"cz_v1"` imports (`405`),
/// and exports outside `"cz_decide"`, `"memory"`, and optional `"__stack_pointer"` (`405`/`406`).
///
/// # Errors
/// Returns every rule the module breaks, tagged with `(401)`..`(406)`.
pub fn check_v2(bytes: &[u8], manifest_page_limit: u64) -> Result<(), Vec<String>> {
    check_for_abi(bytes, manifest_page_limit, AbiVersion::V2)
}

/// Checks a module against the requested [`AbiVersion`].
///
/// # Errors
/// Returns every rule the module breaks, tagged with `(401)`..`(406)`.
#[allow(clippy::too_many_lines)]
pub fn check_for_abi(
    bytes: &[u8],
    manifest_page_limit: u64,
    abi: AbiVersion,
) -> Result<(), Vec<String>> {
    let is_v2 = abi == AbiVersion::V2;
    let abi_label = if is_v2 { "v2" } else { "v1" };
    let expected_module = if is_v2 { ABI_V2_MODULE } else { ABI_V1_MODULE };
    let allowed_imports = if is_v2 { IMPORTS_V2 } else { IMPORTS_V1 };
    let expected_entry = if is_v2 { "cz_decide" } else { "cz_tick" };

    let mut issues = Vec::new();
    if manifest_page_limit == 0 || manifest_page_limit > MEMORY_PAGE_LIMIT {
        issues.push(format!(
            "manifest memory_page_limit {manifest_page_limit} must be in 1..={MEMORY_PAGE_LIMIT} (406)"
        ));
    }
    if bytes.len() > MODULE_BYTE_LIMIT {
        issues.push(format!(
            "module is {} bytes; limit is {MODULE_BYTE_LIMIT} (401)",
            bytes.len()
        ));
    }
    if bytes.len() < 8 || &bytes[0..8] != b"\x00asm\x01\x00\x00\x00" {
        issues.push("invalid WebAssembly binary header (401)".into());
        return Err(issues);
    }
    if let Err(error) = Validator::new_with_features(allowed_features()).validate_all(bytes) {
        issues.push(format!(
            "invalid under the {abi_label} feature set: {error} (403)"
        ));
        return Err(issues);
    }

    let mut func_types: Vec<(Vec<ValType>, Vec<ValType>)> = Vec::new();
    let mut imported_funcs: Vec<u32> = Vec::new();
    let mut seen_imports: BTreeSet<String> = BTreeSet::new();
    let mut local_funcs: Vec<u32> = Vec::new();
    let mut table_count: u32 = 0;
    let mut memory_count: u32 = 0;
    let mut globals: Vec<(ValType, bool)> = Vec::new();
    let mut export_count: u32 = 0;
    let mut exported_globals: BTreeSet<u32> = BTreeSet::new();
    let mut has_memory_export = false;
    let mut stack_pointer_exported = false;
    let mut entry_export: Option<u32> = None;
    let mut total_locals: u32 = 0;
    let mut element_segment_count: u32 = 0;
    let mut data_segment_count: u32 = 0;
    let page_ceiling = manifest_page_limit.min(MEMORY_PAGE_LIMIT);

    for payload in Parser::new(0).parse_all(bytes) {
        let Ok(payload) = payload else {
            issues.push("module could not be parsed (401)".into());
            break;
        };
        match payload {
            Payload::Version { .. } | Payload::End(_) => {}
            // Section 0: Custom sections are unconditionally forbidden (402).
            Payload::CustomSection(reader) => {
                issues.push(format!(
                    "custom section {:?} is forbidden (402)",
                    reader.name()
                ));
            }
            // Section 1: Type section.
            Payload::TypeSection(reader) => {
                if reader.count() > MAX_TYPES {
                    issues.push(format!(
                        "type section has {} entries; limit is {MAX_TYPES} (404)",
                        reader.count()
                    ));
                }
                for ty in reader.into_iter_err_on_gc_types() {
                    match ty {
                        Ok(f) => {
                            if f.params().len() > MAX_PARAMS {
                                issues.push(format!(
                                    "function type has {} params; limit is {MAX_PARAMS} (404)",
                                    f.params().len()
                                ));
                            }
                            if f.results().len() > MAX_RESULTS {
                                issues.push(format!(
                                    "function type has {} results; limit is {MAX_RESULTS} (404)",
                                    f.results().len()
                                ));
                            }
                            if !f.params().iter().copied().all(is_allowed_val_type)
                                || !f.results().iter().copied().all(is_allowed_val_type)
                            {
                                issues.push(
                                    "function types may use only i32 and i64 value types (403)"
                                        .into(),
                                );
                            }
                            func_types.push((f.params().to_vec(), f.results().to_vec()));
                        }
                        Err(_) => {
                            issues.push("type section uses non-function types (403)".into());
                        }
                    }
                }
            }
            // Section 2: Import section.
            Payload::ImportSection(reader) => {
                let mut import_count: u32 = 0;
                for import in reader.into_imports() {
                    let Ok(import) = import else {
                        issues.push("import section entry could not be parsed (401)".into());
                        continue;
                    };
                    import_count = import_count.saturating_add(1);
                    if import_count > MAX_IMPORTS {
                        issues.push(format!("import count exceeds limit {MAX_IMPORTS} (404)"));
                    }
                    let TypeRef::Func(index) = import.ty else {
                        issues.push(format!(
                            "import {}.{} must be a function (405)",
                            import.module, import.name
                        ));
                        continue;
                    };
                    imported_funcs.push(index);
                    if import.module != expected_module {
                        issues.push(format!(
                            "import module {} is not {expected_module} (405)",
                            import.module
                        ));
                        continue;
                    }
                    let Some((_, params, results)) =
                        allowed_imports.iter().find(|(n, _, _)| *n == import.name)
                    else {
                        issues.push(format!(
                            "{} is not a {abi_label} host call (405)",
                            import.name
                        ));
                        continue;
                    };
                    if !seen_imports.insert(import.name.to_string()) {
                        issues.push(format!("duplicate import {} (405)", import.name));
                    }
                    let actual = func_types.get(index as usize);
                    if actual.is_none_or(|(p, r)| p != params || r != results) {
                        issues.push(format!("{} has the wrong signature (405)", import.name));
                    }
                }
            }
            // Section 3: Function section (local functions only).
            Payload::FunctionSection(reader) => {
                if reader.count() > MAX_FUNCTIONS {
                    issues.push(format!(
                        "function section declares {} local functions; limit is {MAX_FUNCTIONS} (404)",
                        reader.count()
                    ));
                }
                local_funcs.extend(reader.into_iter().flatten());
                if local_funcs.len() > MAX_FUNCTIONS as usize {
                    issues.push(format!(
                        "module declares {} local functions; limit is {MAX_FUNCTIONS} (404)",
                        local_funcs.len()
                    ));
                }
            }
            // Section 4: Table section (max 1 table, funcref-only, max 64 elements).
            Payload::TableSection(reader) => {
                for table in reader.into_iter().flatten() {
                    table_count = table_count.saturating_add(1);
                    if table_count > MAX_TABLES {
                        issues.push(format!("table count exceeds limit {MAX_TABLES} (406)"));
                    }
                    if table.ty.element_type != RefType::FUNCREF {
                        issues.push("tables must have element type funcref (403)".into());
                    }
                    if table.ty.table64 {
                        issues.push("table64 is not allowed (403)".into());
                    }
                    match table.ty.maximum {
                        Some(max) if max <= MAX_TABLE_ELEMENTS && table.ty.initial <= max => {}
                        _ => issues.push(format!(
                            "tables must declare a maximum of at most {MAX_TABLE_ELEMENTS} (406)"
                        )),
                    }
                }
            }
            // Section 5: Memory section (max 1 memory, unshared 32-bit, max <= page_ceiling).
            Payload::MemorySection(reader) => {
                for memory in reader.into_iter().flatten() {
                    memory_count = memory_count.saturating_add(1);
                    if memory_count > MAX_MEMORIES {
                        issues.push(format!("memory count exceeds limit {MAX_MEMORIES} (406)"));
                    }
                    match memory.maximum {
                        Some(max) if max <= page_ceiling && memory.initial <= max => {}
                        Some(max) => issues.push(format!(
                            "memory maximum is {max} pages; limit is {page_ceiling} (406)"
                        )),
                        None => issues.push("memory must declare a maximum (406)".into()),
                    }
                    if memory.shared || memory.memory64 {
                        issues.push("memory must be unshared 32-bit (403)".into());
                    }
                }
            }
            // Section 6: Global section (max 64 globals, i32/i64 only).
            Payload::GlobalSection(reader) => {
                for global in reader.into_iter().flatten() {
                    let idx = globals.len();
                    if !is_allowed_val_type(global.ty.content_type) {
                        issues.push("globals may only have type i32 or i64 (403)".into());
                    }
                    if is_v2
                        && global.ty.mutable
                        && !(idx == 0 && global.ty.content_type == ValType::I32)
                    {
                        issues.push(format!(
                            "mutable global {idx} is forbidden in ABI v2 (only global 0: mut i32 stack pointer is allowed) (404)"
                        ));
                    }
                    globals.push((global.ty.content_type, global.ty.mutable));
                }
                if globals.len() > MAX_GLOBALS as usize {
                    issues.push(format!(
                        "global section declares {} globals; limit is {MAX_GLOBALS} (404)",
                        globals.len()
                    ));
                }
            }
            // Section 7: Export section.
            Payload::ExportSection(reader) => {
                for export in reader.into_iter().flatten() {
                    export_count = export_count.saturating_add(1);
                    if export_count > MAX_EXPORTS {
                        issues.push(format!("export count exceeds limit {MAX_EXPORTS} (404)"));
                    }
                    if is_v2 {
                        match export.kind {
                            ExternalKind::Func if export.name == "cz_decide" => {
                                if entry_export.is_some() {
                                    issues.push("duplicate export cz_decide (405)".into());
                                }
                                entry_export = Some(export.index);
                            }
                            ExternalKind::Memory if export.name == "memory" => {
                                if has_memory_export {
                                    issues.push("duplicate export memory (405)".into());
                                }
                                has_memory_export = true;
                            }
                            ExternalKind::Global if export.name == "__stack_pointer" => {
                                if export.name.len() > MAX_EXPORT_GLOBAL_NAME_BYTES {
                                    issues.push(format!(
                                        "exported global name is {} bytes; limit is {MAX_EXPORT_GLOBAL_NAME_BYTES} (405)",
                                        export.name.len()
                                    ));
                                }
                                if stack_pointer_exported {
                                    issues.push("duplicate export __stack_pointer (405)".into());
                                }
                                stack_pointer_exported = true;
                                let valid_sp = export.index == 0
                                    && globals.first() == Some(&(ValType::I32, true));
                                if !valid_sp {
                                    issues.push(
                                        "export __stack_pointer must reference global 0: mut i32 (405)"
                                            .into(),
                                    );
                                }
                            }
                            ExternalKind::Global => {
                                if export.name.len() > MAX_EXPORT_GLOBAL_NAME_BYTES {
                                    issues.push(format!(
                                        "exported global name is {} bytes; limit is {MAX_EXPORT_GLOBAL_NAME_BYTES} (405)",
                                        export.name.len()
                                    ));
                                }
                                issues.push(format!(
                                    "global export {} is not allowed in ABI v2 (405)",
                                    export.name
                                ));
                            }
                            ExternalKind::Func => {
                                issues.push(format!(
                                    "function export {} is not allowed in ABI v2 (405)",
                                    export.name
                                ));
                            }
                            ExternalKind::Memory => {
                                issues.push(format!(
                                    "memory export {} is not allowed in ABI v2 (405)",
                                    export.name
                                ));
                            }
                            _ => issues.push(format!(
                                "export {} has a kind v2 does not allow (405)",
                                export.name
                            )),
                        }
                    } else {
                        match export.kind {
                            ExternalKind::Func if export.name == "cz_tick" => {
                                if entry_export.is_some() {
                                    issues.push("duplicate export cz_tick (405)".into());
                                }
                                entry_export = Some(export.index);
                            }
                            ExternalKind::Func => {
                                issues.push(format!(
                                    "function export {} is not allowed (405)",
                                    export.name
                                ));
                            }
                            ExternalKind::Memory => {
                                if export.name == "memory" {
                                    has_memory_export = true;
                                }
                            }
                            ExternalKind::Global => {
                                if export.name.len() > MAX_EXPORT_GLOBAL_NAME_BYTES {
                                    issues.push(format!(
                                        "exported global name is {} bytes; limit is {MAX_EXPORT_GLOBAL_NAME_BYTES} (405)",
                                        export.name.len()
                                    ));
                                }
                                exported_globals.insert(export.index);
                            }
                            _ => issues.push(format!(
                                "export {} has a kind v1 does not allow (405)",
                                export.name
                            )),
                        }
                    }
                }
            }
            // Section 8: Start section is forbidden.
            Payload::StartSection { .. } => {
                issues.push("start functions are not allowed (403)".into());
            }
            // Section 9: Element section (max 1000 segments; passive/declarative banned in v2).
            Payload::ElementSection(reader) => {
                element_segment_count = element_segment_count.saturating_add(reader.count());
                if element_segment_count > MAX_ELEMENT_SEGMENTS {
                    issues.push(format!(
                        "element section has {element_segment_count} segments; limit is {MAX_ELEMENT_SEGMENTS} (404)"
                    ));
                }
                if is_v2 {
                    for elem in reader {
                        let Ok(elem) = elem else {
                            issues.push("element segment could not be parsed (401)".into());
                            continue;
                        };
                        match elem.kind {
                            ElementKind::Active {
                                table_index,
                                offset_expr,
                            } => {
                                if table_index.unwrap_or(0) != 0 || !is_i32_const_expr(&offset_expr)
                                {
                                    issues.push(
                                        "element segments in ABI v2 must be active table 0 with i32.const offset (403)"
                                            .into(),
                                    );
                                }
                            }
                            ElementKind::Passive | ElementKind::Declared => {
                                issues.push(
                                    "passive and declarative element segments are forbidden in ABI v2 (403)"
                                        .into(),
                                );
                            }
                        }
                    }
                }
            }
            // Section 10: Code section header (count <= 128 + min_avg_bytes_per_function parity).
            Payload::CodeSectionStart { count, size, .. } => {
                if count > MAX_FUNCTIONS {
                    issues.push(format!(
                        "code section has {count} functions; limit is {MAX_FUNCTIONS} (404)"
                    ));
                }
                if size >= MIN_AVG_BYTES_REQ_FUNCS_BYTES
                    && let Some(avg) = size.checked_div(count)
                    && avg < MIN_AVG_BYTES_PER_FUNCTION
                {
                    issues.push(format!(
                        "average bytes per function is {avg}; minimum is {MIN_AVG_BYTES_PER_FUNCTION} when code size >= {MIN_AVG_BYTES_REQ_FUNCS_BYTES} (404)"
                    ));
                }
            }
            // Section 10: Code section entries (repeat-summed locals with checked_add).
            Payload::CodeSectionEntry(body) => {
                let Ok(locals_reader) = body.get_locals_reader() else {
                    issues.push("function locals could not be parsed (401)".into());
                    continue;
                };
                let mut fn_locals: u32 = 0;
                for local in locals_reader {
                    let Ok((repeat, val_type)) = local else {
                        issues.push("function local declaration could not be parsed (401)".into());
                        break;
                    };
                    if !is_allowed_val_type(val_type) {
                        issues.push("function locals may only use i32 or i64 (403)".into());
                    }
                    match fn_locals.checked_add(repeat) {
                        Some(next) => fn_locals = next,
                        None => {
                            issues.push("function local count overflowed (404)".into());
                            fn_locals = u32::MAX;
                            break;
                        }
                    }
                }
                if fn_locals > MAX_LOCALS_PER_FUNCTION {
                    issues.push(format!(
                        "function declares {fn_locals} locals; limit is {MAX_LOCALS_PER_FUNCTION} (404)"
                    ));
                }
                match total_locals.checked_add(fn_locals) {
                    Some(next) => total_locals = next,
                    None => {
                        issues.push("total local count overflowed (404)".into());
                        total_locals = u32::MAX;
                    }
                }
                if total_locals > MAX_TOTAL_LOCALS {
                    issues.push(format!(
                        "module declares {total_locals} total locals; limit is {MAX_TOTAL_LOCALS} (404)"
                    ));
                }
            }
            // Section 11: Data section (max 1000 segments; passive data banned in v2).
            Payload::DataSection(reader) => {
                data_segment_count = data_segment_count.saturating_add(reader.count());
                if data_segment_count > MAX_DATA_SEGMENTS {
                    issues.push(format!(
                        "data section has {data_segment_count} segments; limit is {MAX_DATA_SEGMENTS} (404)"
                    ));
                }
                if is_v2 {
                    for segment in reader {
                        let Ok(segment) = segment else {
                            issues.push("data segment could not be parsed (401)".into());
                            continue;
                        };
                        match segment.kind {
                            DataKind::Active {
                                memory_index: 0,
                                offset_expr,
                            } if is_i32_const_expr(&offset_expr) => {}
                            DataKind::Active { .. } => {
                                issues.push(
                                    "data segments in ABI v2 must target memory 0 with i32.const offset (403)"
                                        .into(),
                                );
                            }
                            DataKind::Passive => {
                                issues.push(
                                    "passive data segments are forbidden in ABI v2 (403)".into(),
                                );
                            }
                        }
                    }
                }
            }
            // Section 12: DataCount section (max 1000 segments in v1; unconditionally banned in v2).
            Payload::DataCountSection { count, .. } => {
                if is_v2 {
                    issues.push(format!(
                        "DataCount section ({count}) is forbidden in ABI v2 (403)"
                    ));
                } else if count > MAX_DATA_SEGMENTS {
                    issues.push(format!(
                        "data count section declares {count} segments; limit is {MAX_DATA_SEGMENTS} (404)"
                    ));
                }
            }
            _ => {
                issues.push(format!(
                    "module contains a section kind {abi_label} does not allow (403)"
                ));
            }
        }
    }

    if memory_count == 1 && !has_memory_export {
        issues.push("module with linear memory must export \"memory\" (406)".into());
    }

    if !is_v2 {
        for (idx, (val_type, mutable)) in globals.iter().enumerate() {
            let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
            if *mutable && !exported_globals.contains(&idx_u32) {
                let is_llvm_stack_pointer = idx == 0 && *val_type == ValType::I32;
                if !is_llvm_stack_pointer {
                    issues.push(format!(
                        "non-exported mutable global {idx} is not allowed (only global 0: mut i32 stack pointer is exempt) (404)"
                    ));
                }
            }
        }
    }

    match entry_export {
        None => issues.push(format!("missing export {expected_entry} (405)")),
        Some(func) => {
            let local = (func as usize).checked_sub(imported_funcs.len());
            let ty = local
                .and_then(|i| local_funcs.get(i))
                .and_then(|t| func_types.get(*t as usize));
            if is_v2 {
                if ty.is_none_or(|(p, r)| !p.is_empty() || r.as_slice() != [ValType::I64]) {
                    issues
                        .push("cz_decide must be a local function of type () -> i64 (405)".into());
                }
            } else if ty.is_none_or(|(p, r)| !p.is_empty() || !r.is_empty()) {
                issues.push("cz_tick must be a local function of type () -> () (405)".into());
            }
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

//! Construct ABI v1 static checks. A module passes only if every rule holds.
//!
//! Enforces 100% 13-section parity (sections `0..=12`) with `cz_engine::vm`.

use std::collections::BTreeSet;

use wasmparser::{
    ExternalKind, Parser, Payload, RefType, TypeRef, ValType, Validator, WasmFeatures,
};

/// Import module every v1 host call comes from.
pub const ABI_V1_MODULE: &str = "cz_v1";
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
const IMPORTS: &[(&str, &[ValType], &[ValType])] = &[
    ("cz_v1_sense", &[ValType::I32], &[ValType::I64]),
    ("cz_v1_draw_joules", &[ValType::I64], &[ValType::I64]),
    ("cz_v1_emit_wave", &[ValType::I64], &[ValType::I32]),
];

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

/// Checks a module. `manifest_page_limit` is the manifest's `memory_page_limit` (`1..=2`).
///
/// # Errors
/// Returns every rule the module breaks.
#[allow(clippy::too_many_lines)]
pub fn check(bytes: &[u8], manifest_page_limit: u64) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if manifest_page_limit == 0 || manifest_page_limit > MEMORY_PAGE_LIMIT {
        issues.push(format!(
            "manifest memory_page_limit {manifest_page_limit} must be in 1..={MEMORY_PAGE_LIMIT}"
        ));
    }
    if bytes.len() > MODULE_BYTE_LIMIT {
        issues.push(format!(
            "module is {} bytes; limit is {MODULE_BYTE_LIMIT}",
            bytes.len()
        ));
    }
    if let Err(error) = Validator::new_with_features(allowed_features()).validate_all(bytes) {
        issues.push(format!("invalid under the v1 feature set: {error}"));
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
    let mut tick_export: Option<u32> = None;
    let mut total_locals: u32 = 0;
    let mut element_segment_count: u32 = 0;
    let mut data_segment_count: u32 = 0;
    let page_ceiling = manifest_page_limit.min(MEMORY_PAGE_LIMIT);

    for payload in Parser::new(0).parse_all(bytes) {
        let Ok(payload) = payload else {
            issues.push("module could not be parsed".into());
            break;
        };
        match payload {
            Payload::Version { .. } | Payload::End(_) => {}
            // Section 0: Custom sections are unconditionally forbidden (fault code 402).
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
                        "type section has {} entries; limit is {MAX_TYPES}",
                        reader.count()
                    ));
                }
                for ty in reader.into_iter_err_on_gc_types() {
                    match ty {
                        Ok(f) => {
                            if f.params().len() > MAX_PARAMS {
                                issues.push(format!(
                                    "function type has {} params; limit is {MAX_PARAMS}",
                                    f.params().len()
                                ));
                            }
                            if f.results().len() > MAX_RESULTS {
                                issues.push(format!(
                                    "function type has {} results; limit is {MAX_RESULTS}",
                                    f.results().len()
                                ));
                            }
                            if !f.params().iter().copied().all(is_allowed_val_type)
                                || !f.results().iter().copied().all(is_allowed_val_type)
                            {
                                issues.push(
                                    "function types may use only i32 and i64 value types".into(),
                                );
                            }
                            func_types.push((f.params().to_vec(), f.results().to_vec()));
                        }
                        Err(_) => issues.push("type section uses non-function types".into()),
                    }
                }
            }
            // Section 2: Import section.
            Payload::ImportSection(reader) => {
                let mut import_count: u32 = 0;
                for import in reader.into_imports() {
                    let Ok(import) = import else {
                        issues.push("import section entry could not be parsed".into());
                        continue;
                    };
                    import_count = import_count.saturating_add(1);
                    if import_count > MAX_IMPORTS {
                        issues.push(format!("import count exceeds limit {MAX_IMPORTS}"));
                    }
                    let TypeRef::Func(index) = import.ty else {
                        issues.push(format!(
                            "import {}.{} must be a function",
                            import.module, import.name
                        ));
                        continue;
                    };
                    imported_funcs.push(index);
                    if import.module != ABI_V1_MODULE {
                        issues.push(format!(
                            "import module {} is not {ABI_V1_MODULE}",
                            import.module
                        ));
                        continue;
                    }
                    let Some((_, params, results)) =
                        IMPORTS.iter().find(|(n, _, _)| *n == import.name)
                    else {
                        issues.push(format!("{} is not a v1 host call", import.name));
                        continue;
                    };
                    if !seen_imports.insert(import.name.to_string()) {
                        issues.push(format!("duplicate import {}", import.name));
                    }
                    let actual = func_types.get(index as usize);
                    if actual.is_none_or(|(p, r)| p != params || r != results) {
                        issues.push(format!("{} has the wrong signature", import.name));
                    }
                }
            }
            // Section 3: Function section (local functions only).
            Payload::FunctionSection(reader) => {
                if reader.count() > MAX_FUNCTIONS {
                    issues.push(format!(
                        "function section declares {} local functions; limit is {MAX_FUNCTIONS}",
                        reader.count()
                    ));
                }
                local_funcs.extend(reader.into_iter().flatten());
                if local_funcs.len() > MAX_FUNCTIONS as usize {
                    issues.push(format!(
                        "module declares {} local functions; limit is {MAX_FUNCTIONS}",
                        local_funcs.len()
                    ));
                }
            }
            // Section 4: Table section (max 1 table, funcref-only, max 64 elements).
            Payload::TableSection(reader) => {
                for table in reader.into_iter().flatten() {
                    table_count = table_count.saturating_add(1);
                    if table_count > MAX_TABLES {
                        issues.push(format!("table count exceeds limit {MAX_TABLES}"));
                    }
                    if table.ty.element_type != RefType::FUNCREF {
                        issues.push("tables must have element type funcref".into());
                    }
                    if table.ty.table64 {
                        issues.push("table64 is not allowed".into());
                    }
                    match table.ty.maximum {
                        Some(max) if max <= MAX_TABLE_ELEMENTS && table.ty.initial <= max => {}
                        _ => issues.push(format!(
                            "tables must declare a maximum of at most {MAX_TABLE_ELEMENTS}"
                        )),
                    }
                }
            }
            // Section 5: Memory section (max 1 memory, unshared 32-bit, max <= page_ceiling).
            Payload::MemorySection(reader) => {
                for memory in reader.into_iter().flatten() {
                    memory_count = memory_count.saturating_add(1);
                    if memory_count > MAX_MEMORIES {
                        issues.push(format!("memory count exceeds limit {MAX_MEMORIES}"));
                    }
                    match memory.maximum {
                        Some(max) if max <= page_ceiling && memory.initial <= max => {}
                        Some(max) => issues.push(format!(
                            "memory maximum is {max} pages; limit is {page_ceiling}"
                        )),
                        None => issues.push("memory must declare a maximum".into()),
                    }
                    if memory.shared || memory.memory64 {
                        issues.push("memory must be unshared 32-bit".into());
                    }
                }
            }
            // Section 6: Global section (max 64 globals, i32/i64 only).
            Payload::GlobalSection(reader) => {
                for global in reader.into_iter().flatten() {
                    if !is_allowed_val_type(global.ty.content_type) {
                        issues.push("globals may only have type i32 or i64".into());
                    }
                    globals.push((global.ty.content_type, global.ty.mutable));
                }
                if globals.len() > MAX_GLOBALS as usize {
                    issues.push(format!(
                        "global section declares {} globals; limit is {MAX_GLOBALS}",
                        globals.len()
                    ));
                }
            }
            // Section 7: Export section (max 16 exports, cz_tick only fn export, memory required).
            Payload::ExportSection(reader) => {
                for export in reader.into_iter().flatten() {
                    export_count = export_count.saturating_add(1);
                    if export_count > MAX_EXPORTS {
                        issues.push(format!("export count exceeds limit {MAX_EXPORTS}"));
                    }
                    match export.kind {
                        ExternalKind::Func if export.name == "cz_tick" => {
                            if tick_export.is_some() {
                                issues.push("duplicate export cz_tick".into());
                            }
                            tick_export = Some(export.index);
                        }
                        ExternalKind::Func => {
                            issues.push(format!("function export {} is not allowed", export.name));
                        }
                        ExternalKind::Memory => {
                            if export.name == "memory" {
                                has_memory_export = true;
                            }
                        }
                        ExternalKind::Global => {
                            if export.name.len() > MAX_EXPORT_GLOBAL_NAME_BYTES {
                                issues.push(format!(
                                    "exported global name is {} bytes; limit is {MAX_EXPORT_GLOBAL_NAME_BYTES}",
                                    export.name.len()
                                ));
                            }
                            exported_globals.insert(export.index);
                        }
                        _ => issues.push(format!(
                            "export {} has a kind v1 does not allow",
                            export.name
                        )),
                    }
                }
            }
            // Section 8: Start section is forbidden.
            Payload::StartSection { .. } => issues.push("start functions are not allowed".into()),
            // Section 9: Element section (max 1000 segments).
            Payload::ElementSection(reader) => {
                element_segment_count = element_segment_count.saturating_add(reader.count());
                if element_segment_count > MAX_ELEMENT_SEGMENTS {
                    issues.push(format!(
                        "element section has {element_segment_count} segments; limit is {MAX_ELEMENT_SEGMENTS}"
                    ));
                }
            }
            // Section 10: Code section header (count <= 128 + min_avg_bytes_per_function parity).
            Payload::CodeSectionStart { count, size, .. } => {
                if count > MAX_FUNCTIONS {
                    issues.push(format!(
                        "code section has {count} functions; limit is {MAX_FUNCTIONS}"
                    ));
                }
                if size >= MIN_AVG_BYTES_REQ_FUNCS_BYTES
                    && let Some(avg) = size.checked_div(count)
                    && avg < MIN_AVG_BYTES_PER_FUNCTION
                {
                    issues.push(format!(
                        "average bytes per function is {avg}; minimum is {MIN_AVG_BYTES_PER_FUNCTION} when code size >= {MIN_AVG_BYTES_REQ_FUNCS_BYTES}"
                    ));
                }
            }
            // Section 10: Code section entries (repeat-summed locals with checked_add).
            Payload::CodeSectionEntry(body) => {
                let Ok(locals_reader) = body.get_locals_reader() else {
                    issues.push("function locals could not be parsed".into());
                    continue;
                };
                let mut fn_locals: u32 = 0;
                for local in locals_reader {
                    let Ok((repeat, val_type)) = local else {
                        issues.push("function local declaration could not be parsed".into());
                        break;
                    };
                    if !is_allowed_val_type(val_type) {
                        issues.push("function locals may only use i32 or i64".into());
                    }
                    match fn_locals.checked_add(repeat) {
                        Some(next) => fn_locals = next,
                        None => {
                            issues.push("function local count overflowed".into());
                            fn_locals = u32::MAX;
                            break;
                        }
                    }
                }
                if fn_locals > MAX_LOCALS_PER_FUNCTION {
                    issues.push(format!(
                        "function declares {fn_locals} locals; limit is {MAX_LOCALS_PER_FUNCTION}"
                    ));
                }
                match total_locals.checked_add(fn_locals) {
                    Some(next) => total_locals = next,
                    None => {
                        issues.push("total local count overflowed".into());
                        total_locals = u32::MAX;
                    }
                }
                if total_locals > MAX_TOTAL_LOCALS {
                    issues.push(format!(
                        "module declares {total_locals} total locals; limit is {MAX_TOTAL_LOCALS}"
                    ));
                }
            }
            // Section 11: Data section (max 1000 segments).
            Payload::DataSection(reader) => {
                data_segment_count = data_segment_count.saturating_add(reader.count());
                if data_segment_count > MAX_DATA_SEGMENTS {
                    issues.push(format!(
                        "data section has {data_segment_count} segments; limit is {MAX_DATA_SEGMENTS}"
                    ));
                }
            }
            // Section 12: DataCount section (max 1000 segments).
            Payload::DataCountSection { count, .. } => {
                if count > MAX_DATA_SEGMENTS {
                    issues.push(format!(
                        "data count section declares {count} segments; limit is {MAX_DATA_SEGMENTS}"
                    ));
                }
            }
            _ => {
                issues.push("module contains a section kind v1 does not allow".into());
            }
        }
    }

    if memory_count == 1 && !has_memory_export {
        issues.push("module with linear memory must export \"memory\"".into());
    }

    for (idx, (val_type, mutable)) in globals.iter().enumerate() {
        let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
        if *mutable && !exported_globals.contains(&idx_u32) {
            let is_llvm_stack_pointer = idx == 0 && *val_type == ValType::I32;
            if !is_llvm_stack_pointer {
                issues.push(format!(
                    "non-exported mutable global {idx} is not allowed (only global 0: mut i32 stack pointer is exempt)"
                ));
            }
        }
    }

    match tick_export {
        None => issues.push("missing export cz_tick".into()),
        Some(func) => {
            let local = (func as usize).checked_sub(imported_funcs.len());
            let ty = local
                .and_then(|i| local_funcs.get(i))
                .and_then(|t| func_types.get(*t as usize));
            if ty.is_none_or(|(p, r)| !p.is_empty() || !r.is_empty()) {
                issues.push("cz_tick must be a local function of type () -> ()".into());
            }
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

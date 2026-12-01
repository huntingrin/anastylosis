//! rc-driver-native: L2 native-binary driver (ELF, PE, Mach-O).
//!
//! The driver is strictly static: it reads bytes, never executes or loads the
//! target, and emits graded claims. `O` claims are structural facts read from
//! the container; `D` claims are derived from strings and disassembly. Any
//! parse or read failure degrades to one inferred `probe.error` claim instead
//! of panicking or returning an empty set.

use rc_core::{Artifact, Claim, Domain, Format, Grade, Hash, Method};
use rc_probe::Driver;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Hard cap on bytes scanned for strings, per artifact.
const MAX_STRINGS_BYTES: usize = 64 * 1024 * 1024;
/// Caps for emitted lists.
const MAX_SECTIONS: usize = 60;
const MAX_NAMES: usize = 200;
const MAX_LIBS: usize = 100;
const MAX_NOTABLE: usize = 40;
const MAX_DISASM: usize = 64;
/// Longest prefix of a single string kept for analysis.
const MAX_STRING_PREFIX: usize = 512;

/// String fingerprints, in table order, used for language attribution.
const LANG_FINGERPRINTS: &[(&str, &[&str])] = &[
    ("rust", &["rustc", "core::panicking"]),
    ("go", &[".gopclntab", "go1."]),
    ("cpp", &["libstdc++", "msvcp", "__cxa_"]),
    ("dotnet", &["mscoree"]),
    ("swift", &["__swift5_"]),
    ("objc", &["__objc_"]),
    ("unity", &["il2cpp", "UnityPlayer", "libunity"]),
    ("electron", &["Electron", "node.dll"]),
    ("upx", &["UPX!"]),
];

/// Attribution priority: packing and engine markers outrank the host language.
const LANG_PRIORITY: &[&str] = &[
    "upx", "unity", "electron", "dotnet", "swift", "objc", "rust", "go", "cpp",
];

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeDriver;

impl Driver for NativeDriver {
    fn id(&self) -> &'static str {
        "rc-driver-native"
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        matches!(artifact.format, Format::Elf | Format::Pe | Format::MachO)
    }

    fn probe(&self, artifact: &Artifact) -> Vec<Claim> {
        let bytes = match read_artifact(artifact) {
            Ok(bytes) => bytes,
            Err(err) => return vec![error_claim(artifact, err)],
        };
        let object = match goblin::Object::parse(&bytes) {
            Ok(object) => object,
            Err(err) => return vec![error_claim(artifact, format!("parse failed: {err}"))],
        };

        let claims = match object {
            goblin::Object::Elf(elf) => probe_elf(artifact, &bytes, &elf),
            goblin::Object::PE(pe) => probe_pe(artifact, &bytes, &pe),
            goblin::Object::Mach(goblin::mach::Mach::Binary(macho)) => {
                probe_macho(artifact, &bytes, &macho)
            }
            goblin::Object::Mach(goblin::mach::Mach::Fat(multi)) => {
                probe_fat(artifact, &bytes, &multi)
            }
            other => vec![error_claim(
                artifact,
                format!("unsupported object kind: {}", object_kind(&other)),
            )],
        };

        if claims.is_empty() {
            vec![error_claim(artifact, "probe produced no claims")]
        } else {
            claims
        }
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(NativeDriver)
}

// ---------------------------------------------------------------------------
// Claims
// ---------------------------------------------------------------------------

fn claim_with(
    artifact: &Artifact,
    predicate: &str,
    value: Value,
    grade: Grade,
    evidence: Vec<Hash>,
) -> Claim {
    let method = Method::new("rc-driver-native", env!("CARGO_PKG_VERSION"))
        .with_params(json!({ "static_only": true }));
    Claim::new(
        Domain::Native,
        artifact.hash.to_string(),
        predicate,
        value,
        grade,
        evidence,
        method,
        artifact.hash.clone(),
    )
}

fn observed(artifact: &Artifact, predicate: &str, value: Value) -> Claim {
    claim_with(
        artifact,
        predicate,
        value,
        Grade::O,
        vec![artifact.hash.clone()],
    )
}

fn derived(artifact: &Artifact, predicate: &str, value: Value) -> Claim {
    claim_with(
        artifact,
        predicate,
        value,
        Grade::D,
        vec![artifact.hash.clone()],
    )
}

fn error_claim(artifact: &Artifact, message: impl Into<String>) -> Claim {
    claim_with(
        artifact,
        "probe.error",
        json!({ "error": message.into(), "format": artifact.format.as_str() }),
        Grade::I,
        Vec::new(),
    )
}

fn object_kind(object: &goblin::Object<'_>) -> &'static str {
    match object {
        goblin::Object::Elf(_) => "elf",
        goblin::Object::PE(_) => "pe",
        goblin::Object::TE(_) => "te",
        goblin::Object::COFF(_) => "coff",
        goblin::Object::Mach(_) => "macho",
        goblin::Object::Archive(_) => "archive",
        goblin::Object::Unknown(_) => "unknown",
        _ => "unknown",
    }
}

fn read_artifact(artifact: &Artifact) -> Result<Vec<u8>, String> {
    let path = artifact
        .uri
        .strip_prefix("file://")
        .unwrap_or(artifact.uri.as_str());
    std::fs::read(path).map_err(|err| format!("cannot read {}: {err}", artifact.uri))
}

// ---------------------------------------------------------------------------
// Shared observation model
// ---------------------------------------------------------------------------

struct Observed {
    format: &'static str,
    arch: &'static str,
    bits: u32,
    little_endian: bool,
    entry: u64,
    sections_total: usize,
    sections: Vec<Value>,
    segments: usize,
    imports_total: usize,
    imports: Vec<String>,
    exports_total: usize,
    exports: Vec<String>,
    libs_total: usize,
    libs: Vec<String>,
    build_id: Option<String>,
    code_signature: Option<bool>,
    min_os: Option<(String, String)>,
    entry_offset: Option<usize>,
    /// Address reported to the disassembler as the instruction pointer.
    entry_va: u64,
}

impl Observed {
    fn new(format: &'static str) -> Self {
        Self {
            format,
            arch: "unknown",
            bits: 0,
            little_endian: true,
            entry: 0,
            sections_total: 0,
            sections: Vec::new(),
            segments: 0,
            imports_total: 0,
            imports: Vec::new(),
            exports_total: 0,
            exports: Vec::new(),
            libs_total: 0,
            libs: Vec::new(),
            build_id: None,
            code_signature: None,
            min_os: None,
            entry_offset: None,
            entry_va: 0,
        }
    }
}

fn section_value(name: &str, size: u64, flags: u64) -> Value {
    json!({ "name": name, "size": size, "flags": format!("0x{flags:x}") })
}

/// Sort, dedupe, cap; return the true count and the emitted head.
fn finish_names(mut names: Vec<String>) -> (usize, Vec<String>) {
    names.retain(|name| !name.is_empty());
    names.sort();
    names.dedup();
    let total = names.len();
    names.truncate(MAX_NAMES);
    (total, names)
}

fn finish_libs(mut libs: Vec<String>) -> (usize, Vec<String>) {
    libs.retain(|lib| !lib.is_empty());
    libs.sort();
    libs.dedup();
    let total = libs.len();
    libs.truncate(MAX_LIBS);
    (total, libs)
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

fn probe_elf<'a>(artifact: &Artifact, bytes: &'a [u8], elf: &goblin::elf::Elf<'a>) -> Vec<Claim> {
    if let Some(err) = elf_sanity(elf, bytes.len()) {
        return vec![error_claim(artifact, err)];
    }

    let mut obs = Observed::new("elf");
    obs.arch = elf_arch(elf.header.e_machine);
    obs.bits = if elf.is_64 { 64 } else { 32 };
    obs.little_endian = elf.little_endian;
    obs.entry = elf.entry;
    obs.entry_va = elf.entry;

    obs.sections_total = elf.section_headers.len();
    for shdr in elf.section_headers.iter().take(MAX_SECTIONS) {
        let name = elf.shdr_strtab.get_at(shdr.sh_name).unwrap_or("");
        obs.sections
            .push(section_value(name, shdr.sh_size, shdr.sh_flags));
    }

    obs.segments = elf.program_headers.len();
    obs.build_id = elf_build_id(elf, bytes);

    let use_dyn = !elf.dynsyms.is_empty();
    let symtab = if use_dyn { &elf.dynsyms } else { &elf.syms };
    let strtab = if use_dyn { &elf.dynstrtab } else { &elf.strtab };

    let mut exports = Vec::new();
    let mut imports = Vec::new();
    for sym in symtab.iter() {
        let Some(name) = strtab.get_at(sym.st_name) else {
            continue;
        };
        if sym.is_import() {
            imports.push(name.to_string());
        } else if sym.st_shndx != 0 && (sym.st_info >> 4) != 0 {
            exports.push(name.to_string());
        }
    }
    (obs.imports_total, obs.imports) = finish_names(imports);
    (obs.exports_total, obs.exports) = finish_names(exports);
    (obs.libs_total, obs.libs) =
        finish_libs(elf.libraries.iter().map(|lib| (*lib).to_string()).collect());

    if elf.entry != 0 {
        obs.entry_offset = elf_entry_offset(elf, elf.entry);
    }

    emit_native(artifact, bytes, obs)
}

/// Structural invariants goblin does not enforce. A file that only carries the
/// ELF magic parses "successfully" but is not a usable ELF; report that.
fn elf_sanity(elf: &goblin::elf::Elf<'_>, len: usize) -> Option<String> {
    let header = &elf.header;
    if header.e_version != u32::from(goblin::elf::header::EV_CURRENT) {
        return Some(format!(
            "invalid ELF header: e_version {} is not 1",
            header.e_version
        ));
    }
    let (ehsize, phentsize, shentsize) = if elf.is_64 {
        (64u16, 56u16, 64u16)
    } else {
        (52u16, 32u16, 40u16)
    };
    if header.e_ehsize != ehsize {
        return Some(format!(
            "invalid ELF header: e_ehsize {} != {ehsize}",
            header.e_ehsize
        ));
    }
    if header.e_phnum > 0 && header.e_phentsize != phentsize {
        return Some(format!(
            "invalid ELF header: e_phentsize {} != {phentsize}",
            header.e_phentsize
        ));
    }
    if header.e_shnum > 0 && header.e_shentsize != shentsize {
        return Some(format!(
            "invalid ELF header: e_shentsize {} != {shentsize}",
            header.e_shentsize
        ));
    }
    if header.e_phnum == 0 && header.e_entry != 0 {
        return Some(
            "invalid ELF header: entry point set but no program headers present".to_string(),
        );
    }
    let ph_end = header
        .e_phoff
        .saturating_add(u64::from(header.e_phnum).saturating_mul(u64::from(header.e_phentsize)));
    if header.e_phnum > 0 && ph_end > len as u64 {
        return Some(format!(
            "invalid ELF header: program headers end at {ph_end} beyond file size {len}"
        ));
    }
    None
}

fn elf_arch(machine: u16) -> &'static str {
    use goblin::elf::header::*;
    match machine {
        EM_X86_64 => "x86_64",
        EM_386 => "x86",
        EM_AARCH64 => "aarch64",
        EM_ARM => "arm",
        EM_RISCV => "riscv",
        EM_MIPS => "mips",
        EM_PPC64 => "ppc64",
        EM_PPC => "ppc",
        _ => "unknown",
    }
}

fn elf_build_id<'a>(elf: &goblin::elf::Elf<'a>, bytes: &'a [u8]) -> Option<String> {
    let notes = elf.iter_note_headers(bytes)?;
    for note in notes.flatten() {
        if note.name == "GNU" && note.n_type == goblin::elf::note::NT_GNU_BUILD_ID {
            return Some(hex_encode(note.desc));
        }
    }
    None
}

fn elf_entry_offset(elf: &goblin::elf::Elf<'_>, entry: u64) -> Option<usize> {
    use goblin::elf::program_header::PT_LOAD;
    for phdr in &elf.program_headers {
        if phdr.p_type == PT_LOAD
            && entry >= phdr.p_vaddr
            && entry < phdr.p_vaddr.saturating_add(phdr.p_filesz)
        {
            let offset = phdr.p_offset.checked_add(entry - phdr.p_vaddr)?;
            return usize::try_from(offset).ok();
        }
    }
    None
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

fn probe_pe(artifact: &Artifact, bytes: &[u8], pe: &goblin::pe::PE<'_>) -> Vec<Claim> {
    if pe.header.coff_header.machine == 0 {
        return vec![error_claim(artifact, "invalid PE: COFF machine type is 0")];
    }

    let mut obs = Observed::new("pe");
    obs.arch = pe_arch(pe.header.coff_header.machine);
    obs.bits = if pe.is_64 { 64 } else { 32 };
    obs.little_endian = true;
    obs.entry = pe.image_base.saturating_add(u64::from(pe.entry));
    obs.entry_va = obs.entry;

    obs.sections_total = pe.sections.len();
    for section in pe.sections.iter().take(MAX_SECTIONS) {
        let name = section.name().unwrap_or("");
        let size = u64::from(section.virtual_size.max(section.size_of_raw_data));
        obs.sections.push(section_value(
            name,
            size,
            u64::from(section.characteristics),
        ));
    }

    // PE images have sections, not loadable segments; report 0 rather than
    // reinterpreting sections as segments.
    obs.segments = 0;

    let imports = pe
        .imports
        .iter()
        .map(|import| import.name.to_string())
        .collect();
    let exports = pe
        .exports
        .iter()
        .filter_map(|export| export.name.map(str::to_string))
        .collect();
    (obs.imports_total, obs.imports) = finish_names(imports);
    (obs.exports_total, obs.exports) = finish_names(exports);
    (obs.libs_total, obs.libs) =
        finish_libs(pe.libraries.iter().map(|lib| (*lib).to_string()).collect());

    obs.entry_offset = pe_entry_offset(pe, pe.entry);

    emit_native(artifact, bytes, obs)
}

fn pe_arch(machine: u16) -> &'static str {
    use goblin::pe::header::*;
    match machine {
        COFF_MACHINE_X86_64 => "x86_64",
        COFF_MACHINE_X86 => "x86",
        COFF_MACHINE_ARM64 => "aarch64",
        COFF_MACHINE_ARMNT | COFF_MACHINE_ARM => "arm",
        _ => "unknown",
    }
}

fn pe_entry_offset(pe: &goblin::pe::PE<'_>, rva: u32) -> Option<usize> {
    for section in &pe.sections {
        let start = section.virtual_address;
        let size = section.virtual_size.max(section.size_of_raw_data);
        if rva >= start && rva < start.saturating_add(size) {
            let offset = u64::from(section.pointer_to_raw_data) + u64::from(rva - start);
            return usize::try_from(offset).ok();
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

fn probe_fat(artifact: &Artifact, bytes: &[u8], multi: &goblin::mach::MultiArch<'_>) -> Vec<Claim> {
    // `nfat_arch` is attacker-controlled and goblin parses the architecture
    // headers lazily, so the count must be checked against the bytes actually
    // read before anything is preallocated for it.
    if !fat_arch_count_fits(bytes, multi.narches) {
        return vec![error_claim(
            artifact,
            format!(
                "fat mach-o header claims {} slices, too many for {} bytes",
                multi.narches,
                bytes.len()
            ),
        )];
    }

    let mut arches = Vec::with_capacity(multi.narches);
    for arch in multi.iter_arches() {
        match arch {
            Ok(arch) => arches.push(arch),
            Err(err) => {
                return vec![error_claim(
                    artifact,
                    format!("fat mach-o parse failed: {err}"),
                )];
            }
        }
    }

    // Each slice keeps its container index so the primary Mach-O can be
    // re-parsed, plus a stable arch label for reporting and ranking.
    let mut slices: Vec<(usize, &'static str, goblin::mach::fat::FatArch)> = arches
        .into_iter()
        .enumerate()
        .map(|(index, arch)| (index, macho_slice_arch(arch.cputype, arch.cpusubtype), arch))
        .collect();
    // Deterministic output order: arch label, subtype, then file offset. The
    // container order varies between toolchain versions for the same sources.
    slices.sort_by(|a, b| {
        a.1.cmp(b.1)
            .then(a.2.cpusubtype.cmp(&b.2.cpusubtype))
            .then(a.2.offset.cmp(&b.2.offset))
    });

    let universal = observed(
        artifact,
        "binary.universal",
        json!({
            "count": slices.len(),
            "slices": slices
                .iter()
                .map(|(_, arch, header)| json!({
                    "arch": arch,
                    "cpusubtype": header.cpusubtype(),
                    "bits": if header.is_64() { 64 } else { 32 },
                    "offset": header.offset,
                    "size": header.size,
                }))
                .collect::<Vec<_>>(),
        }),
    );
    let mut claims = vec![universal];

    // Scalar `binary.*` claims describe one deterministic primary slice:
    // arm64e, then arm64, then x86_64, otherwise the first slice in order.
    let mut order: Vec<usize> = (0..slices.len()).collect();
    order.sort_by_key(|index| slice_rank(slices[*index].1));
    for index in order {
        if let Ok(goblin::mach::SingleArch::MachO(macho)) = multi.get(slices[index].0) {
            let slice = slices[index].2.slice(bytes);
            claims.append(&mut probe_macho_slice(artifact, bytes, slice, &macho));
            return claims;
        }
    }

    claims.push(error_claim(
        artifact,
        "fat mach-o contains no supported architecture",
    ));
    claims
}

/// Whether `narches` fat headers (20 bytes each, after the 8-byte header) fit
/// in `bytes`. Rejects counts that cannot describe real input, so a malformed
/// header cannot force a huge allocation.
fn fat_arch_count_fits(bytes: &[u8], narches: usize) -> bool {
    const FAT_HEADER_SIZE: usize = 8;
    const FAT_ARCH_SIZE: usize = 20;
    let available = bytes.len().saturating_sub(FAT_HEADER_SIZE);
    narches <= available / FAT_ARCH_SIZE
}

/// Arch label for a fat slice. arm64e shares `CPU_TYPE_ARM64` with arm64 but
/// is reported distinctly so the slice list is unambiguous.
fn macho_slice_arch(cputype: u32, cpusubtype: u32) -> &'static str {
    use goblin::mach::constants::cputype::*;
    if cputype == CPU_TYPE_ARM64 && cpusubtype & !CPU_SUBTYPE_MASK == CPU_SUBTYPE_ARM64_E {
        "arm64e"
    } else {
        macho_arch(cputype)
    }
}

/// Primary-slice preference; lower wins.
fn slice_rank(arch: &str) -> u8 {
    match arch {
        "arm64e" => 0,
        "aarch64" => 1,
        "x86_64" => 2,
        _ => 3,
    }
}

fn probe_macho(artifact: &Artifact, bytes: &[u8], macho: &goblin::mach::MachO<'_>) -> Vec<Claim> {
    probe_macho_slice(artifact, bytes, bytes, macho)
}

/// `container` is the artifact as read (strings, file size); `slice` is the
/// bytes of `macho` itself (entry offsets, disassembly).
fn probe_macho_slice(
    artifact: &Artifact,
    container: &[u8],
    slice: &[u8],
    macho: &goblin::mach::MachO<'_>,
) -> Vec<Claim> {
    let mut obs = Observed::new("macho");
    obs.arch = macho_arch(macho.header.cputype);
    obs.bits = if macho.is_64 { 64 } else { 32 };
    obs.little_endian = macho.little_endian;
    obs.entry = macho.entry;
    obs.entry_va = macho.entry;
    obs.segments = macho.segments.len();

    for iterator in macho.segments.sections() {
        for section in iterator.flatten() {
            let (section, _data) = section;
            obs.sections_total += 1;
            if obs.sections.len() < MAX_SECTIONS {
                let name = section.name().unwrap_or("");
                obs.sections
                    .push(section_value(name, section.size, u64::from(section.flags)));
            }
        }
    }

    let mut imports = Vec::new();
    if let Ok(found) = macho.imports() {
        imports.extend(found.iter().map(|import| import.name.to_string()));
    }
    let mut exports = Vec::new();
    if let Ok(found) = macho.exports() {
        exports.extend(found.iter().map(|export| export.name.clone()));
    }
    (obs.imports_total, obs.imports) = finish_names(imports);
    (obs.exports_total, obs.exports) = finish_names(exports);
    (obs.libs_total, obs.libs) =
        finish_libs(macho.libs.iter().map(|lib| (*lib).to_string()).collect());

    let mut signed = false;
    for command in &macho.load_commands {
        match &command.command {
            goblin::mach::load_command::CommandVariant::CodeSignature(_) => signed = true,
            goblin::mach::load_command::CommandVariant::BuildVersion(build) => {
                obs.min_os = Some((
                    platform_name(build.platform).to_string(),
                    format!(
                        "{}.{}.{}",
                        build.minos >> 16,
                        (build.minos >> 8) & 0xff,
                        build.minos & 0xff
                    ),
                ));
            }
            _ => {}
        }
    }
    obs.code_signature = Some(signed);

    if macho.entry != 0 {
        obs.entry_offset = macho_entry_offset(macho, macho.entry);
    }

    emit_native_with(artifact, container, slice, obs)
}

fn macho_arch(cputype: u32) -> &'static str {
    use goblin::mach::constants::cputype::*;
    match cputype {
        CPU_TYPE_X86_64 => "x86_64",
        CPU_TYPE_X86 => "x86",
        CPU_TYPE_ARM64 => "aarch64",
        CPU_TYPE_ARM => "arm",
        CPU_TYPE_POWERPC64 => "ppc64",
        CPU_TYPE_POWERPC => "ppc",
        _ => "unknown",
    }
}

fn platform_name(platform: u32) -> &'static str {
    match platform {
        1 => "macos",
        2 => "ios",
        3 => "tvos",
        4 => "watchos",
        6 => "maccatalyst",
        7 => "iossimulator",
        10 => "driverkit",
        11 => "visionos",
        _ => "unknown",
    }
}

fn macho_entry_offset(macho: &goblin::mach::MachO<'_>, entry: u64) -> Option<usize> {
    for segment in macho.segments.iter() {
        if entry >= segment.vmaddr && entry < segment.vmaddr.saturating_add(segment.filesize) {
            let offset = segment.fileoff.checked_add(entry - segment.vmaddr)?;
            return usize::try_from(offset).ok();
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Emission
// ---------------------------------------------------------------------------

fn emit_native(artifact: &Artifact, bytes: &[u8], obs: Observed) -> Vec<Claim> {
    emit_native_with(artifact, bytes, bytes, obs)
}

/// `container` is the artifact as read; `code` is the region that
/// `obs.entry_offset` is relative to (the same bytes unless the container is
/// a fat Mach-O).
fn emit_native_with(
    artifact: &Artifact,
    container: &[u8],
    code: &[u8],
    obs: Observed,
) -> Vec<Claim> {
    let scan = scan_strings(container);
    let mut extra_names: Vec<&str> = obs
        .libs
        .iter()
        .map(String::as_str)
        .chain(obs.sections.iter().filter_map(section_name))
        .collect();
    extra_names.extend(standard_names(obs.format));
    let langs = scan.languages_with(&extra_names);

    let mut claims = Vec::with_capacity(20);
    claims.push(observed(
        artifact,
        "binary.format",
        json!({ "format": obs.format }),
    ));
    claims.push(observed(
        artifact,
        "binary.arch",
        json!({ "arch": obs.arch }),
    ));
    claims.push(observed(
        artifact,
        "binary.bits",
        json!({ "bits": obs.bits }),
    ));
    claims.push(observed(
        artifact,
        "binary.endian",
        json!({ "endian": if obs.little_endian { "little" } else { "big" } }),
    ));
    claims.push(observed(
        artifact,
        "binary.entry",
        json!({ "address": obs.entry, "hex": format!("0x{:x}", obs.entry) }),
    ));
    claims.push(observed(
        artifact,
        "binary.sections",
        json!({ "count": obs.sections_total, "items": obs.sections }),
    ));
    claims.push(observed(
        artifact,
        "binary.segments",
        json!({ "count": obs.segments }),
    ));
    claims.push(observed(
        artifact,
        "binary.imports",
        json!({ "count": obs.imports_total, "names": obs.imports }),
    ));
    claims.push(observed(
        artifact,
        "binary.exports",
        json!({ "count": obs.exports_total, "names": obs.exports }),
    ));
    claims.push(observed(
        artifact,
        "binary.libs",
        json!({ "count": obs.libs_total, "names": obs.libs }),
    ));
    if let Some(build_id) = &obs.build_id {
        claims.push(observed(
            artifact,
            "binary.build_id",
            json!({ "build_id": build_id }),
        ));
    }
    if let Some(present) = obs.code_signature {
        claims.push(observed(
            artifact,
            "binary.code_signature",
            json!({ "present": present }),
        ));
    }
    if let Some((platform, min_os)) = &obs.min_os {
        claims.push(observed(
            artifact,
            "binary.min_os",
            json!({ "platform": platform, "min_os": min_os }),
        ));
    }
    claims.push(observed(
        artifact,
        "binary.file_size",
        json!({ "bytes": container.len() }),
    ));

    let primary = LANG_PRIORITY
        .iter()
        .find(|lang| langs.contains_key(*lang))
        .copied()
        .unwrap_or("unknown");
    let mut matches = Map::new();
    for (lang, patterns) in &langs {
        matches.insert(lang.to_string(), json!(patterns));
    }
    claims.push(derived(
        artifact,
        "binary.lang",
        json!({ "primary": primary, "matches": matches }),
    ));

    claims.push(derived(
        artifact,
        "strings.stats",
        json!({
            "total": scan.total,
            "urls": scan.urls,
            "paths": scan.paths,
            "version_like": scan.versions,
        }),
    ));
    claims.push(derived(artifact, "strings.notable", json!(scan.notable)));

    if obs.arch == "x86" || obs.arch == "x86_64" {
        let bits = if obs.arch == "x86_64" { 64 } else { 32 };
        if let Some(offset) = obs.entry_offset {
            let histogram = disassemble(code, offset, obs.entry_va, bits);
            if !histogram.is_empty() {
                claims.push(derived(artifact, "disasm.mnemonics", json!(histogram)));
            }
        }
    }

    claims
}

fn section_name(value: &Value) -> Option<&str> {
    value.get("name").and_then(Value::as_str)
}

/// Container-name fingerprints that are not plain strings in the payload.
fn standard_names(format: &str) -> Vec<&'static str> {
    match format {
        "elf" => vec![".gopclntab", ".note.go.buildid", "__objc_"],
        "macho" => vec!["__swift5_", "__objc_"],
        "pe" => vec![".rdata"],
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Scan {
    total: usize,
    urls: usize,
    paths: usize,
    versions: usize,
    notable: Vec<String>,
    notable_seen: HashSet<String>,
    langs: BTreeMap<&'static str, BTreeSet<&'static str>>,
}

impl Scan {
    fn observe(&mut self, raw: &[u8]) {
        self.total += 1;
        let prefix = &raw[..raw.len().min(MAX_STRING_PREFIX)];
        let text = String::from_utf8_lossy(prefix);
        if text.contains("://") {
            self.urls += 1;
        }
        if looks_like_path(&text) {
            self.paths += 1;
        }
        if has_version(&text) {
            self.versions += 1;
        }
        self.fingerprint(&text);
        if self.notable.len() < MAX_NOTABLE && is_notable(&text) {
            let capped: String = text.chars().take(160).collect();
            if self.notable_seen.insert(capped.clone()) {
                self.notable.push(capped);
            }
        }
    }

    fn fingerprint(&mut self, text: &str) {
        for (lang, patterns) in LANG_FINGERPRINTS {
            for pattern in *patterns {
                if text.contains(pattern) {
                    self.langs.entry(lang).or_default().insert(pattern);
                }
            }
        }
    }

    fn languages_with(&self, extra: &[&str]) -> BTreeMap<&'static str, Vec<String>> {
        let mut merged: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
        for (lang, patterns) in &self.langs {
            merged
                .entry(lang)
                .or_default()
                .extend(patterns.iter().map(|p| (*p).to_string()));
        }
        for text in extra {
            for (lang, patterns) in LANG_FINGERPRINTS {
                for pattern in *patterns {
                    if text.contains(pattern) {
                        merged
                            .entry(lang)
                            .or_default()
                            .insert((*pattern).to_string());
                    }
                }
            }
        }
        merged
            .into_iter()
            .map(|(lang, patterns)| (lang, patterns.into_iter().collect()))
            .collect()
    }
}

fn scan_strings(bytes: &[u8]) -> Scan {
    let data = &bytes[..bytes.len().min(MAX_STRINGS_BYTES)];
    let mut scan = Scan::default();
    let mut start = None;
    for (index, &byte) in data.iter().enumerate() {
        if (0x20..=0x7e).contains(&byte) {
            if start.is_none() {
                start = Some(index);
            }
        } else if let Some(begin) = start.take() {
            if index - begin >= 4 {
                scan.observe(&data[begin..index]);
            }
        }
    }
    if let Some(begin) = start {
        if data.len() - begin >= 4 {
            scan.observe(&data[begin..]);
        }
    }
    scan
}

fn looks_like_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    let unix = text.starts_with('/') && text.len() > 1 && text[1..].contains('/');
    let windows = bytes.get(1) == Some(&b':')
        && bytes.get(2) == Some(&b'\\')
        && bytes.first().is_some_and(u8::is_ascii_alphabetic);
    unix || windows
}

fn has_version(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    (1..bytes.len() - 1).any(|index| {
        bytes[index] == b'.'
            && bytes[index - 1].is_ascii_digit()
            && bytes[index + 1].is_ascii_digit()
    })
}

fn is_notable(text: &str) -> bool {
    text.contains("://") || looks_like_path(text) || text.to_ascii_lowercase().contains("copyright")
}

// ---------------------------------------------------------------------------
// Disassembly
// ---------------------------------------------------------------------------

fn disassemble(bytes: &[u8], offset: usize, ip: u64, bits: u32) -> BTreeMap<String, u64> {
    let mut histogram = BTreeMap::new();
    let Some(code) = bytes.get(offset..) else {
        return histogram;
    };
    let mut decoder = iced_x86::Decoder::with_ip(bits, code, ip, iced_x86::DecoderOptions::NONE);
    for _ in 0..MAX_DISASM {
        if !decoder.can_decode() {
            break;
        }
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        let mnemonic = format!("{:?}", instruction.mnemonic()).to_ascii_lowercase();
        *histogram.entry(mnemonic).or_insert(0u64) += 1;
    }
    histogram
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    fn artifact_for(path: &Path, format: Format) -> Artifact {
        let bytes = std::fs::read(path).expect("read artifact");
        Artifact::new(
            Hash::of_bytes(&bytes),
            path.to_string_lossy().to_string(),
            bytes.len() as u64,
            format,
        )
    }

    fn claim<'a>(claims: &'a [Claim], predicate: &str) -> &'a Claim {
        claims
            .iter()
            .find(|claim| claim.predicate == predicate)
            .unwrap_or_else(|| {
                panic!(
                    "missing {predicate}; got {:?}",
                    claims
                        .iter()
                        .map(|c| c.predicate.as_str())
                        .collect::<Vec<_>>()
                )
            })
    }

    #[test]
    fn accepts_native_formats_only() {
        let elf = Artifact::new(Hash::of_bytes(b"e"), "e", 1, Format::Elf);
        let pe = Artifact::new(Hash::of_bytes(b"p"), "p", 1, Format::Pe);
        let macho = Artifact::new(Hash::of_bytes(b"m"), "m", 1, Format::MachO);
        let png = Artifact::new(Hash::of_bytes(b"i"), "i", 1, Format::Png);
        let driver = NativeDriver;
        assert!(driver.accepts(&elf));
        assert!(driver.accepts(&pe));
        assert!(driver.accepts(&macho));
        assert!(!driver.accepts(&png));

        let missing = driver.probe(&elf);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].predicate, "probe.error");
        assert_eq!(missing[0].grade, Grade::I);
    }

    #[test]
    fn probes_current_executable_as_macho() {
        let exe = std::env::current_exe().expect("current exe");
        let artifact = artifact_for(&exe, Format::MachO);
        let driver = NativeDriver;

        let claims = driver.probe(&artifact);
        assert!(
            claims.len() >= 8,
            "expected >= 8 claims, got {}: {:?}",
            claims.len(),
            claims
                .iter()
                .map(|c| c.predicate.as_str())
                .collect::<Vec<_>>()
        );

        let format = claim(&claims, "binary.format");
        assert_eq!(format.value["format"], "macho");
        assert_eq!(format.grade, Grade::O);

        let bits = claim(&claims, "binary.bits");
        assert_eq!(bits.value["bits"], 64);

        let imports = claim(&claims, "binary.imports");
        let exports = claim(&claims, "binary.exports");
        let imported = imports.value["names"]
            .as_array()
            .map(|names| !names.is_empty())
            .unwrap_or(false);
        let exported = exports.value["names"]
            .as_array()
            .map(|names| !names.is_empty())
            .unwrap_or(false);
        assert!(imported || exported, "imports and exports both empty");

        let stats = claim(&claims, "strings.stats");
        assert!(stats.value["total"].as_u64().unwrap_or(0) > 0);
        let notable = claim(&claims, "strings.notable");
        let notable_len = notable.value.as_array().map(Vec::len).unwrap_or(0);
        assert!(notable_len <= MAX_NOTABLE);

        if let Some(disasm) = claims
            .iter()
            .find(|claim| claim.predicate == "disasm.mnemonics")
        {
            let sum: u64 = disasm
                .value
                .as_object()
                .map(|map| map.values().filter_map(Value::as_u64).sum())
                .unwrap_or(0);
            assert!(sum <= MAX_DISASM as u64, "histogram summed to {sum}");
        }

        let rerun = driver.probe(&artifact);
        let first: Vec<&str> = claims.iter().map(|c| c.id.as_str()).collect();
        let second: Vec<&str> = rerun.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(first, second, "claim ids must be deterministic");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn fat_binary_reports_every_slice() {
        let path = Path::new("/bin/ls");
        let bytes = std::fs::read(path).expect("read /bin/ls");
        let expected = match goblin::Object::parse(&bytes) {
            Ok(goblin::Object::Mach(goblin::mach::Mach::Fat(multi))) => multi.narches,
            // Thin host binary: the thin Mach-O tests below still apply.
            _ => return,
        };
        assert!(expected >= 2, "/bin/ls should be universal, got {expected}");

        let artifact = artifact_for(path, Format::MachO);
        let claims = NativeDriver.probe(&artifact);
        let universal = claim(&claims, "binary.universal");
        assert_eq!(universal.grade, Grade::O);
        assert_eq!(universal.value["count"], expected);

        let slices = universal.value["slices"].as_array().expect("slices array");
        assert_eq!(slices.len(), expected);
        let arches: Vec<&str> = slices
            .iter()
            .map(|slice| slice["arch"].as_str().expect("slice arch"))
            .collect();
        let mut sorted = arches.clone();
        sorted.sort_unstable();
        assert_eq!(arches, sorted, "slices must be in deterministic arch order");

        for slice in slices {
            assert!(slice["bits"].as_u64().is_some(), "{slice}");
            assert!(slice["offset"].as_u64().is_some(), "{slice}");
            assert!(slice["size"].as_u64().unwrap_or(0) > 0, "{slice}");
        }

        // Scalar `binary.*` claims describe exactly one primary slice.
        assert_eq!(
            claims
                .iter()
                .filter(|c| c.predicate == "binary.arch")
                .count(),
            1
        );
        if arches.contains(&"arm64e") {
            assert_eq!(claim(&claims, "binary.arch").value["arch"], "aarch64");
        }

        let rerun = NativeDriver.probe(&artifact);
        let ids: Vec<&str> = claims.iter().map(|c| c.id.as_str()).collect();
        let rerun_ids: Vec<&str> = rerun.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, rerun_ids, "claim ids must be deterministic");
        assert_eq!(claim(&rerun, "binary.universal").value, universal.value);
    }

    #[test]
    fn fat_header_with_absurd_slice_count_errors_without_allocating() {
        // A fat header claiming u32::MAX slices in a 72-byte file: the count
        // must be rejected from the real input size, not preallocated.
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
        bytes.extend_from_slice(&u32::MAX.to_be_bytes());
        bytes.extend_from_slice(&[0u8; 64]);
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(&bytes).expect("write malformed fat header");
        file.flush().expect("flush malformed fat header");

        let artifact = Artifact::new(
            Hash::of_bytes(&bytes),
            file.path().to_string_lossy().to_string(),
            bytes.len() as u64,
            Format::MachO,
        );
        let claims = NativeDriver.probe(&artifact);
        assert_eq!(claims.len(), 1, "got {:?}", claims);
        assert_eq!(claims[0].predicate, "probe.error");
        assert_eq!(claims[0].grade, Grade::I);
        assert!(
            claims[0].value["error"]
                .as_str()
                .is_some_and(|error| error.contains("slices")),
            "unexpected error: {}",
            claims[0].value
        );
    }

    #[test]
    fn stub_elf_magic_only_yields_probe_error() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rc-cli/tests/fixtures/sample.elf");
        let artifact = artifact_for(&path, Format::Elf);
        let claims = NativeDriver.probe(&artifact);
        assert!(!claims.is_empty());
        let error = claim(&claims, "probe.error");
        assert_eq!(error.grade, Grade::I);
        assert!(error.evidence.is_empty());
        assert!(error.value["error"].as_str().unwrap_or("").len() > 4);
    }

    #[test]
    fn garbage_elf_magic_does_not_panic() {
        let mut bytes = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        let mut seed: u32 = 0x1234_5678;
        for _ in 0..8 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            bytes.push((seed >> 24) as u8);
        }
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(&bytes).expect("write garbage");
        file.flush().expect("flush garbage");

        let artifact = Artifact::new(
            Hash::of_bytes(&bytes),
            file.path().to_string_lossy().to_string(),
            bytes.len() as u64,
            Format::Elf,
        );
        let claims = NativeDriver.probe(&artifact);
        assert!(!claims.is_empty());
        assert!(claims.iter().any(|c| c.predicate == "probe.error"));
    }

    #[test]
    fn disassembly_histogram_is_capped() {
        let histogram = disassemble(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3], 0, 0x1000, 64);
        assert!(!histogram.is_empty(), "expected x86 instructions");
        let sum: u64 = histogram.values().sum();
        assert!(sum <= MAX_DISASM as u64);
        assert_eq!(histogram.get("ret").copied(), Some(1));

        let truncated = disassemble(&[0x55], 4, 0, 64);
        assert!(truncated.is_empty());
    }
}

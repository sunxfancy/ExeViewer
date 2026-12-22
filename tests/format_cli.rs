use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ExeViewer"))
        .args(args)
        .output()
        .expect("run CLI")
}

fn write_temp(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "exeviewer-{}-{}-{}",
        name,
        std::process::id(),
        bytes.len()
    ));
    fs::write(&path, bytes).unwrap();
    path
}

fn pe64_with_import() -> Vec<u8> {
    let mut data = vec![0u8; 0x400];
    data[0] = b'M';
    data[1] = b'Z';
    data[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    let pe = 0x40usize;
    data[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    data[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    data[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = coff + 20;
    data[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    data[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
    data[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    data[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    data[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes());
    data[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes());
    data[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    data[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    data[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    data[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let import_dir = opt + 112 + 8;
    data[import_dir..import_dir + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    data[import_dir + 4..import_dir + 8].copy_from_slice(&40u32.to_le_bytes());
    let sect = opt + 240;
    data[sect..sect + 6].copy_from_slice(b".rdata");
    data[sect + 8..sect + 12].copy_from_slice(&0x200u32.to_le_bytes());
    data[sect + 12..sect + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    data[sect + 16..sect + 20].copy_from_slice(&0x200u32.to_le_bytes());
    data[sect + 20..sect + 24].copy_from_slice(&0x200u32.to_le_bytes());
    // pelite treats a descriptor as empty when FirstThunk is zero.
    data[0x200..0x204].copy_from_slice(&0x1060u32.to_le_bytes()); // OriginalFirstThunk
    data[0x20c..0x210].copy_from_slice(&0x1040u32.to_le_bytes()); // Name
    data[0x210..0x214].copy_from_slice(&0x1070u32.to_le_bytes()); // FirstThunk
    data[0x240..0x24d].copy_from_slice(b"KERNEL32.dll\0");
    data[0x260..0x268].copy_from_slice(&0x1080u64.to_le_bytes());
    data[0x270..0x278].copy_from_slice(&0x1080u64.to_le_bytes());
    data[0x282..0x28e].copy_from_slice(b"ExitProcess\0");
    data
}

fn macho64_with_dylib() -> Vec<u8> {
    let dylib = b"/usr/lib/libSystem.B.dylib\0";
    let rpath = b"@executable_path/../lib\0";
    let dylib_cmd_size = align8(24 + dylib.len());
    let rpath_cmd_size = align8(12 + rpath.len());
    let sizeofcmds = dylib_cmd_size + rpath_cmd_size;
    let mut data = vec![0u8; 32 + sizeofcmds];
    data[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    data[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    data[8..12].copy_from_slice(&3u32.to_le_bytes());
    data[12..16].copy_from_slice(&2u32.to_le_bytes());
    data[16..20].copy_from_slice(&2u32.to_le_bytes());
    data[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
    let mut cursor = 32;
    data[cursor..cursor + 4].copy_from_slice(&0xcu32.to_le_bytes());
    data[cursor + 4..cursor + 8].copy_from_slice(&(dylib_cmd_size as u32).to_le_bytes());
    data[cursor + 8..cursor + 12].copy_from_slice(&24u32.to_le_bytes());
    data[cursor + 16..cursor + 20].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    data[cursor + 20..cursor + 24].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    data[cursor + 24..cursor + 24 + dylib.len()].copy_from_slice(dylib);
    cursor += dylib_cmd_size;
    data[cursor..cursor + 4].copy_from_slice(&0x8000_001cu32.to_le_bytes());
    data[cursor + 4..cursor + 8].copy_from_slice(&(rpath_cmd_size as u32).to_le_bytes());
    data[cursor + 8..cursor + 12].copy_from_slice(&12u32.to_le_bytes());
    data[cursor + 12..cursor + 12 + rpath.len()].copy_from_slice(rpath);
    data
}

fn fat_macho() -> Vec<u8> {
    let slice = macho64_with_dylib();
    let slice_off = 0x1000u32;
    let mut data = vec![0u8; slice_off as usize + slice.len()];
    data[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    data[4..8].copy_from_slice(&1u32.to_be_bytes());
    data[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    data[12..16].copy_from_slice(&3u32.to_be_bytes());
    data[16..20].copy_from_slice(&slice_off.to_be_bytes());
    data[20..24].copy_from_slice(&(slice.len() as u32).to_be_bytes());
    data[24..28].copy_from_slice(&12u32.to_be_bytes());
    data[slice_off as usize..].copy_from_slice(&slice);
    data
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[test]
fn inspect_pe_lists_declared_imports() {
    let path = write_temp("sample.exe", &pe64_with_import());
    let text = run(&["inspect", path.to_str().unwrap()]);
    let json = run(&["inspect", path.to_str().unwrap(), "--format", "json"]);
    let report = run(&["--report", path.to_str().unwrap()]);
    fs::remove_file(&path).unwrap();
    assert!(text.status.success(), "{:?}", text);
    let stdout = String::from_utf8(text.stdout).unwrap();
    assert!(stdout.contains("PE inspection"));
    assert!(stdout.contains("KERNEL32.dll"));
    assert!(stdout.contains("ExitProcess"));
    assert!(stdout.contains("Parser: pelite"));
    assert!(stdout.contains("Compatibility: NOT ASSESSED"));
    assert!(json.status.success(), "{:?}", json);
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["format"], "pe");
    assert_eq!(value["parser"], "pelite");
    assert_eq!(value["pe"]["imports"][0], "KERNEL32.dll");
    assert_eq!(value["pe"]["machine_name"], "x86-64");
    assert_eq!(value["image"]["dependencies"][0]["symbols"][0], "ExitProcess");
    assert!(report.status.success(), "{:?}", report);
    assert!(String::from_utf8_lossy(&report.stdout).contains("KERNEL32.dll"));
}

#[test]
fn inspect_macho_and_fat_list_dylibs() {
    let thin = write_temp("sample.macho", &macho64_with_dylib());
    let fat = write_temp("sample.fat", &fat_macho());
    let thin_json = run(&["inspect", thin.to_str().unwrap(), "--format", "json"]);
    let fat_json = run(&["inspect", fat.to_str().unwrap(), "--format", "json"]);
    fs::remove_file(&thin).unwrap();
    fs::remove_file(&fat).unwrap();
    assert!(thin_json.status.success(), "{:?}", thin_json);
    let thin_value: serde_json::Value = serde_json::from_slice(&thin_json.stdout).unwrap();
    assert_eq!(thin_value["format"], "macho");
    assert_eq!(thin_value["parser"], "schnauzer");
    assert_eq!(
        thin_value["macho"]["slices"][0]["dylibs"][0]["name"],
        "/usr/lib/libSystem.B.dylib"
    );
    assert_eq!(
        thin_value["macho"]["slices"][0]["rpaths"][0],
        "@executable_path/../lib"
    );
    assert!(fat_json.status.success(), "{:?}", fat_json);
    let fat_value: serde_json::Value = serde_json::from_slice(&fat_json.stdout).unwrap();
    assert_eq!(fat_value["format"], "macho_fat");
    assert_eq!(fat_value["macho"]["fat"], true);
    assert_eq!(fat_value["macho"]["slices"].as_array().unwrap().len(), 1);
}

#[test]
fn diagnose_pe_and_macho_are_incomplete_not_compatible() {
    let pe = write_temp("diag.exe", &pe64_with_import());
    let macho = write_temp("diag.macho", &macho64_with_dylib());
    let pe_out = run(&["diagnose", pe.to_str().unwrap(), "--format", "json"]);
    let macho_out = run(&["diagnose", macho.to_str().unwrap(), "--format", "json"]);
    fs::remove_file(&pe).unwrap();
    fs::remove_file(&macho).unwrap();
    assert_eq!(pe_out.status.code(), Some(2), "{:?}", pe_out);
    assert_eq!(macho_out.status.code(), Some(2), "{:?}", macho_out);
    let pe_report: serde_json::Value = serde_json::from_slice(&pe_out.stdout).unwrap();
    let macho_report: serde_json::Value = serde_json::from_slice(&macho_out.stdout).unwrap();
    assert_eq!(pe_report["kind"], "diagnosis");
    assert_eq!(pe_report["status"], "incomplete");
    assert_eq!(pe_report["format"], "pe");
    assert_eq!(pe_report["diagnostics"][0]["rule_id"], "UNSUPPORTED_LOADER");
    assert_eq!(macho_report["format"], "macho");
    assert_eq!(macho_report["status"], "incomplete");
}

#[test]
fn truncated_pe_and_unknown_files_fail_without_panic() {
    let mut mz = vec![0u8; 64];
    mz[..2].copy_from_slice(b"MZ");
    let path = write_temp("truncated.exe", &mz);
    let inspect = run(&["inspect", path.to_str().unwrap(), "--format", "json"]);
    let diagnose = run(&["diagnose", path.to_str().unwrap(), "--format", "json"]);
    fs::remove_file(&path).unwrap();
    assert_eq!(inspect.status.code(), Some(2));
    assert_eq!(diagnose.status.code(), Some(2));
    let inspect_err: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(inspect_err["kind"], "error");
    assert!(!String::from_utf8_lossy(&inspect.stderr).contains("panicked"));
}

#[test]
fn committed_exe_and_macos_fixtures_can_be_inspected() {
    let exe = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/hello.exe");
    let macho = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/hello-macos");

    let exe_text = run(&["inspect", exe]);
    let exe_json = run(&["inspect", exe, "--format", "json"]);
    let macho_text = run(&["inspect", macho]);
    let macho_json = run(&["inspect", macho, "--format", "json"]);
    assert!(exe_text.status.success(), "{:?}", exe_text);
    assert!(macho_text.status.success(), "{:?}", macho_text);

    let exe_out = String::from_utf8(exe_text.stdout).unwrap();
    assert!(exe_out.contains("Parser: pelite"));
    assert!(exe_out.contains("KERNEL32.dll"));
    assert!(exe_out.contains("puts"));

    let macho_out = String::from_utf8(macho_text.stdout).unwrap();
    assert!(macho_out.contains("Parser: schnauzer"));
    assert!(macho_out.contains("/usr/lib/libSystem.B.dylib"));

    let exe_value: serde_json::Value = serde_json::from_slice(&exe_json.stdout).unwrap();
    assert_eq!(exe_value["format"], "pe");
    assert_eq!(exe_value["parser"], "pelite");
    assert!(exe_value["pe"]["imports"]
        .as_array()
        .unwrap()
        .iter()
        .any(|name| name == "KERNEL32.dll"));

    let macho_value: serde_json::Value = serde_json::from_slice(&macho_json.stdout).unwrap();
    assert_eq!(macho_value["format"], "macho");
    assert_eq!(macho_value["parser"], "schnauzer");
    assert_eq!(
        macho_value["macho"]["slices"][0]["dylibs"][0]["name"],
        "/usr/lib/libSystem.B.dylib"
    );
}

#[test]
fn elf_inspect_still_reports_needed() {
    let output = run(&["inspect", env!("CARGO_BIN_EXE_ExeViewer")]);
    assert!(output.status.success(), "{:?}", output);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("ELF inspection"));
    assert!(text.contains("Parser: elf"));
    assert!(text.contains("NEEDED:"));
}

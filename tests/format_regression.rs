use std::fs;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ExeViewer"))
        .args(args)
        .output()
        .expect("run CLI")
}

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn assert_structured(name: &str, command: &str, output: &Output) {
    assert!(
        output.status.code() == Some(0) || output.status.code() == Some(2),
        "{name} {command} {:?}",
        output
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("panicked"),
        "{name} {command} {:?}",
        output
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!("{name} {command} invalid json: {error} {output:?}");
    });
    assert_eq!(value["schema_version"], 1, "{name} {command}");
    let kind = value["kind"].as_str().unwrap();
    if output.status.code() == Some(0) {
        assert_eq!(kind, "inspection", "{name} {command}");
    } else if kind == "diagnosis" {
        // A still-parseable PE or Mach-O image is reported as incomplete, not as a parse error.
        assert_eq!(value["status"], "incomplete", "{name} {command}");
    } else {
        assert_eq!(kind, "error", "{name} {command}");
        assert_eq!(value["status"], "incomplete", "{name} {command}");
    }
}

#[test]
fn truncated_prefixes_of_real_fixtures_stay_structured() {
    for name in ["hello.exe", "hello.dll", "hello-macos", "hello-macos-fat"] {
        let original = fixture(name);
        for end in [0, 1, 2, 4, 16, 32, 64, original.len() / 2] {
            let path = std::env::temp_dir().join(format!(
                "exeviewer-trunc-{}-{}-{}",
                name,
                end,
                std::process::id()
            ));
            fs::write(&path, &original[..end.min(original.len())]).unwrap();
            for command in ["inspect", "diagnose"] {
                let output = run(&[command, path.to_str().unwrap(), "--format", "json"]);
                assert_structured(&format!("{name}:{end}"), command, &output);
                if end < 4 {
                    assert_eq!(output.status.code(), Some(2), "{name}:{end} {command}");
                }
            }
            fs::remove_file(path).unwrap();
        }
    }
}

#[test]
fn seeded_fixture_mutations_never_panic_or_emit_invalid_json() {
    for (name, seed) in [
        ("hello.exe", 20261222u64),
        ("hello.dll", 20261223),
        ("hello-macos", 20261224),
        ("hello-macos-fat", 20261225),
    ] {
        let original = fixture(name);
        let mut state = seed;
        let path = std::env::temp_dir().join(format!(
            "exeviewer-mut-{}-{}",
            name,
            std::process::id()
        ));
        for case in 0..24 {
            let mut data = original.clone();
            let flips = 1 + (case % 4);
            for _ in 0..flips {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let offset = (state as usize) % data.len();
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                data[offset] ^= 1 << ((state as usize) % 8);
            }
            fs::write(&path, &data).unwrap();
            for command in ["inspect", "diagnose"] {
                let output = run(&[command, path.to_str().unwrap(), "--format", "json"]);
                assert_structured(&format!("{name}:{case}"), command, &output);
            }
        }
        fs::remove_file(path).unwrap();
    }
}

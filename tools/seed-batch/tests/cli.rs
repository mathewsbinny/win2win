use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture {
    root: tempfile::TempDir,
    image: PathBuf,
    profile: Value,
}

fn write_json(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let image = root.path().join("target.exe");
        let mut pe = vec![0; 0x200];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x94] = 0xe0;
        pe[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
        pe[0xb4..0xb8].copy_from_slice(&0x400000u32.to_le_bytes());
        pe[0xd0..0xd4].copy_from_slice(&0x4000u32.to_le_bytes());
        fs::write(&image, &pe).unwrap();
        let profile = json!({
            "schema": "win2win.runtime-profile.v1",
            "sha256": format!("{:x}", Sha256::digest(&pe)),
            "seeds": [0x401000],
        });
        write_json(&root.path().join("input-profile.json"), &profile);
        fs::create_dir(root.path().join("evidence")).unwrap();
        Self {
            root,
            image,
            profile,
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn run(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_win2win-seed-batch"))
            .current_dir(self.root.path())
            .args([
                "--image",
                "target.exe",
                "--candidates",
                "candidates.json",
                "--profile",
                "input-profile.json",
                "--evidence-dir",
                "evidence",
                "--out-profile",
                "proposed.json",
                "--report",
                "report.json",
            ])
            .args(extra)
            .output()
            .unwrap()
    }

    fn json(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.file(name)).unwrap()).unwrap()
    }
}

#[test]
fn compiles_a_proposed_profile_from_isolated_evidence() {
    let fixture = Fixture::new();
    write_json(
        &fixture.file("candidates.json"),
        &json!({"candidates": [
            "0x00401100", {"va": 0x401200, "cfg": "custom.cfg.json", "coverage": "custom.coverage.json"},
            0x401000, 0x1000
        ]}),
    );
    for (va, cfg, coverage, supported) in [
        (
            0x401100,
            "evidence/00401100.cfg.json",
            "evidence/00401100.coverage.json",
            true,
        ),
        (0x401200, "custom.cfg.json", "custom.coverage.json", false),
    ] {
        write_json(
            &fixture.file(cfg),
            &json!({
                "schema": "win2win.cfg.v1", "instructions": [{"address": va}], "diagnostics": [],
            }),
        );
        write_json(
            &fixture.file(coverage),
            &json!({
                "schema": "win2win.coverage.v1", "admitted_instructions": 1,
                "supported_instruction_forms": u32::from(supported),
                "unsupported_forms": if supported { json!([]) } else { json!([{"form": "bad"}]) },
            }),
        );
    }
    let output = fixture.run(&[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fixture.json("input-profile.json"), fixture.profile);
    assert_eq!(
        fixture.json("proposed.json")["seeds"],
        json!([0x401000, 0x401100])
    );
    let report = fixture.json("report.json");
    assert_eq!(report["candidate_count"], 4);
    assert_eq!(report["accepted_count"], 1);
    assert_eq!(report["already_present_count"], 1);
    assert_eq!(report["rejected_count"], 2);
    assert_eq!(
        report["results"][3]["reasons"][0],
        "unsupported instruction forms"
    );
}

#[test]
fn refuses_an_evidence_output_that_aliases_the_input_image() {
    let fixture = Fixture::new();
    let before = fs::read(&fixture.image).unwrap();
    write_json(
        &fixture.file("candidates.json"),
        &json!([
            {"va": 0x401100, "cfg": "target.exe"}
        ]),
    );
    let output = fixture.run(&["--tool", env!("CARGO_BIN_EXE_win2win-seed-batch")]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("evidence aliases another input or output"));
    assert_eq!(fs::read(&fixture.image).unwrap(), before);
    assert!(!fixture.file("proposed.json").exists());
}

#[test]
fn rejects_inconsistent_isolated_evidence() {
    let fixture = Fixture::new();
    let reports = [
        (
            0x401100,
            json!({"entry": 0x401104, "admitted_instructions": 1, "supported_instruction_forms": 1}),
            "isolated entry mismatch",
        ),
        (0x401200, json!({}), "invalid coverage instruction counts"),
        (
            0x401300,
            json!({"admitted_instructions": 2, "supported_instruction_forms": 2}),
            "CFG and coverage instruction counts differ",
        ),
        (
            0x401400,
            json!({"images": null, "admitted_instructions": 1, "supported_instruction_forms": 1}),
            "coverage image identity mismatch",
        ),
    ];
    write_json(
        &fixture.file("candidates.json"),
        &json!(reports.iter().map(|(va, _, _)| va).collect::<Vec<_>>()),
    );
    for (va, mut coverage, _) in reports.clone() {
        write_json(
            &fixture.file(&format!("evidence/{va:08x}.cfg.json")),
            &json!({"schema": "win2win.cfg.v1", "entry": va, "instructions": [{"address": va}]}),
        );
        coverage["schema"] = json!("win2win.coverage.v1");
        write_json(
            &fixture.file(&format!("evidence/{va:08x}.coverage.json")),
            &coverage,
        );
    }
    let output = fixture.run(&[]);
    assert!(output.status.success());
    let report = fixture.json("report.json");
    assert_eq!(report["accepted_count"], 0);
    for (index, (_, _, reason)) in reports.iter().enumerate() {
        assert_eq!(report["results"][index]["reasons"], json!([reason]));
    }
}

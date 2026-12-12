use clap::Parser;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(about = "Replay a Win2Win function fixture against an independent reference")]
struct Args {
    #[arg(long, conflicts_with_all = ["fixture", "reference", "image", "module", "checked", "optimized"])]
    suite: Option<PathBuf>,
    #[arg(long, required_unless_present = "suite")]
    fixture: Option<PathBuf>,
    #[arg(long, required_unless_present = "suite")]
    reference: Option<PathBuf>,
    #[arg(long, required_unless_present = "suite")]
    image: Option<PathBuf>,
    #[arg(long)]
    module: Vec<PathBuf>,
    #[arg(long, required_unless_present = "suite")]
    checked: Option<PathBuf>,
    #[arg(long, required_unless_present = "suite")]
    optimized: Option<PathBuf>,
}

struct ReplayInput {
    fixture: PathBuf,
    reference: PathBuf,
    image: PathBuf,
    module: Vec<PathBuf>,
    checked: PathBuf,
    optimized: PathBuf,
}

fn suite_inputs(path: &Path) -> Result<Vec<(String, ReplayInput)>> {
    let mut document = document(path, "win2win.function-suite.v1")?;
    let root = path.parent().unwrap_or_else(|| Path::new("."));
    let mut names = std::collections::BTreeSet::new();
    cases(&mut document)?
        .into_iter()
        .map(|entry| {
            let name = entry["name"]
                .as_str()
                .filter(|name| !name.trim().is_empty())
                .ok_or("suite entry requires a name")?;
            if !names.insert(name.to_owned()) {
                return Err(format!("duplicate suite entry {name}").into());
            }
            let resolve = |value: &Value| -> Result<PathBuf> {
                let file = value
                    .as_str()
                    .filter(|file| !file.is_empty())
                    .ok_or_else(|| format!("{name}: expected a nonempty path"))?;
                Ok(root.join(file))
            };
            let modules = match entry.get("modules") {
                None => Vec::new(),
                Some(list) => list
                    .as_array()
                    .ok_or("modules must be an array")?
                    .iter()
                    .map(resolve)
                    .collect::<Result<_>>()?,
            };
            Ok((
                name.to_owned(),
                ReplayInput {
                    fixture: resolve(&entry["fixture"])?,
                    reference: resolve(&entry["reference"])?,
                    image: resolve(&entry["image"])?,
                    module: modules,
                    checked: resolve(&entry["checked"])?,
                    optimized: resolve(&entry["optimized"])?,
                },
            ))
        })
        .collect()
}
fn document(path: &Path, schema: &str) -> Result<Value> {
    let input: Value = serde_json::from_slice(&fs::read(path)?)?;
    if input["schema"] != schema {
        return Err(format!("{}: expected schema {schema}", path.display()).into());
    }
    Ok(input)
}

fn cases(input: &mut Value) -> Result<Vec<Value>> {
    match input.get_mut("cases").map(Value::take) {
        Some(Value::Array(cases)) if !cases.is_empty() => Ok(cases),
        _ => Err("expected a nonempty cases array".into()),
    }
}

fn fixture_cases(contents: &str) -> Result<Vec<String>> {
    let mut cases: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut entry_seen = false;
    for (line_index, raw) in contents.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "---" {
            if !entry_seen {
                return Err(format!(
                    "fixture line {}: missing entry before separator",
                    line_index + 1
                )
                .into());
            }
            cases.push(std::mem::take(&mut current));
            entry_seen = false;
            continue;
        }
        let directive = line.split_whitespace().next().ok_or("missing directive")?;
        match directive {
            "entry" if !entry_seen => entry_seen = true,
            "entry" => {
                return Err(format!("fixture line {}: duplicate entry", line_index + 1).into())
            }
            "sentinel" | "budget" | "regs" | "mem" | "dump" | "stub" | "xmm0" | "xmm1" | "xmm2"
            | "xmm3" | "xmm4" | "xmm5" | "xmm6" | "xmm7" => {}
            _ => {
                return Err(format!(
                    "fixture line {}: unknown directive {directive}",
                    line_index + 1
                )
                .into())
            }
        }
        current.push_str(line);
        current.push('\n');
    }
    if !entry_seen {
        return Err("fixture must end with a case containing an entry".into());
    }
    cases.push(current);
    Ok(cases)
}

fn run(program: &Path, args: &ReplayInput, fixture: &Path, output: &Path) -> Result<Value> {
    let mut runner = Command::new(program.canonicalize()?);
    runner.arg(&args.image);
    for module in &args.module {
        runner.arg("--module").arg(module);
    }
    let result = runner
        .arg("--diff-function")
        .arg(fixture)
        .arg(output)
        .output()?;
    if !result.status.success() {
        return Err(format!(
            "{}: {}: {}",
            program.display(),
            result.status,
            String::from_utf8_lossy(&result.stderr)
        )
        .into());
    }
    let mut states = cases(&mut document(output, "win2win.diff-results.v1")?)?;
    if states.len() != 1 {
        return Err(format!(
            "{}: expected one runner state, got {}",
            program.display(),
            states.len()
        )
        .into());
    }
    states.pop().ok_or_else(|| "missing runner state".into())
}

fn sha256(path: &Path) -> Result<String> {
    let mut input = fs::File::open(path)?;
    let mut digest = Sha256::new();
    std::io::copy(&mut input, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

fn state_difference(field: &str, expected: &Value, actual: &Value) -> Value {
    json!({"field": field, "expected": expected, "actual": actual})
}

fn read_bytes(value: &Value) -> Result<Vec<u8>> {
    let text = value.as_str().ok_or("expected a hexadecimal string")?;
    if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid hexadecimal bytes".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|at| Ok(u8::from_str_radix(&text[at..at + 2], 16)?))
        .collect()
}

fn word(value: &Value) -> Option<u32> {
    value.as_u64().and_then(|number| u32::try_from(number).ok())
}

fn validate_reference(reference: &Value) -> Result<()> {
    let object = reference
        .as_object()
        .ok_or("reference case must be an object")?;
    let fields = [
        "entry",
        "ok",
        "eip",
        "regs",
        "dumps",
        "flags",
        "flags_mask",
        "mxcsr",
        "fsw",
        "xmm",
        "st",
        "fault_kind",
        "fault_address",
        "fault_access",
        "stub_calls",
    ];
    for field in object.keys() {
        if !fields.contains(&field.as_str()) {
            return Err(format!("unknown reference field {field}").into());
        }
    }
    if word(&reference["entry"]).is_none()
        || word(&reference["eip"]).is_none()
        || !reference["ok"].is_boolean()
        || !reference["regs"]
            .as_array()
            .is_some_and(|regs| regs.len() == 8 && regs.iter().all(|reg| word(reg).is_some()))
    {
        return Err("reference case requires entry, ok, eip and eight 32-bit registers".into());
    }
    let dumps = reference["dumps"]
        .as_array()
        .ok_or("reference case requires a dumps array")?;
    for dump in dumps {
        let address = word(&dump["address"]).ok_or("dump requires a 32-bit address")?;
        let bytes = read_bytes(&dump["hex"])?;
        if u64::from(address) + bytes.len() as u64 > 1u64 << 32 {
            return Err("dump extends past the guest address space".into());
        }
    }
    if let Some(calls) = reference.get("stub_calls") {
        let calls = calls.as_array().ok_or("stub_calls must be an array")?;
        for call in calls {
            let object = call.as_object().ok_or("stub call must be an object")?;
            if object.len() != 6
                || ["target", "return_address", "esp", "ecx", "edx"]
                    .iter()
                    .any(|field| word(&call[field]).is_none())
                || !call["args"].as_array().is_some_and(|args| {
                    args.len() <= 64 && args.iter().all(|arg| word(arg).is_some())
                })
            {
                return Err("stub call requires five ABI fields and 0 to 64 stack words".into());
            }
        }
    }
    if let Some(access) = reference.get("fault_access") {
        if reference["ok"] != false
            || reference["fault_kind"] != "memory"
            || !matches!(access.as_str(), Some("read" | "write" | "execute"))
        {
            return Err("fault_access requires a memory fault and read, write, or execute".into());
        }
    }
    if reference["ok"] == false
        && (!reference["fault_kind"]
            .as_str()
            .is_some_and(|kind| !kind.is_empty())
            || word(&reference["fault_address"]).is_none())
    {
        return Err("expected faults require fault_kind and fault_address".into());
    }
    if object.contains_key("flags") != object.contains_key("flags_mask")
        || (object.contains_key("flags")
            && (word(&reference["flags"]).is_none()
                || word(&reference["flags_mask"]).is_none_or(|mask| mask == 0)))
    {
        return Err("flags require a nonzero 32-bit flags_mask".into());
    }
    Ok(())
}

fn compare_dumps(expected: &[Value], actual: &Value) -> Result<Option<Value>> {
    let Some(actual) = actual
        .as_array()
        .filter(|dumps| dumps.len() == expected.len())
    else {
        return Ok(Some(
            json!({"field": "dump_count", "expected": expected.len(),
                              "actual": actual.as_array().map(Vec::len)}),
        ));
    };
    for (want, got) in expected.iter().zip(actual) {
        if want["address"] != got["address"] {
            return Ok(Some(state_difference(
                "dump_address",
                &want["address"],
                &got["address"],
            )));
        }
        let want_bytes = read_bytes(&want["hex"])?;
        let Ok(got_bytes) = read_bytes(&got["hex"]) else {
            return Ok(Some(state_difference(
                "dump_hex",
                &want["hex"],
                &got["hex"],
            )));
        };
        if want_bytes.len() != got_bytes.len() {
            return Ok(Some(
                json!({"field":"dump_length", "address":want["address"],
                "expected":want_bytes.len(), "actual":got_bytes.len()}),
            ));
        }
        for (offset, (want_byte, got_byte)) in want_bytes.iter().zip(&got_bytes).enumerate() {
            if want_byte != got_byte {
                let address = u64::from(word(&want["address"]).ok_or("invalid dump address")?)
                    + offset as u64;
                return Ok(Some(json!({"field":"memory", "address":address,
                                      "expected":want_byte, "actual":got_byte})));
            }
        }
    }
    Ok(None)
}

fn first_difference(reference: &Value, actual: &Value) -> Result<Option<Value>> {
    // Evaluate identity and execution outcome before comparing the returned state.
    for field in [
        "entry",
        "ok",
        "fault_kind",
        "fault_address",
        "fault_access",
        "eip",
        "mxcsr",
        "fsw",
        "xmm",
        "st",
    ] {
        if let Some(expected) = reference.get(field) {
            if actual.get(field) != Some(expected) {
                return Ok(Some(state_difference(field, expected, &actual[field])));
            }
        }
    }
    if let Some(expected) = reference["stub_calls"].as_array() {
        let actual = actual["stub_calls"].as_array();
        let count = actual.map(Vec::len);
        if count != Some(expected.len()) {
            return Ok(Some(json!({
                "field":"stub_call_count", "expected":expected.len(), "actual":count
            })));
        }
        for (index, (wanted, observed)) in expected
            .iter()
            .zip(actual.into_iter().flatten())
            .enumerate()
        {
            if wanted != observed {
                return Ok(Some(json!({
                    "field":"stub_call", "index":index, "expected":wanted, "actual":observed
                })));
            }
        }
    }
    if actual["regs"] != reference["regs"] {
        return Ok(Some(state_difference(
            "regs",
            &reference["regs"],
            &actual["regs"],
        )));
    }
    if let Some(mask) = word(&reference["flags_mask"]) {
        let want = word(&reference["flags"]).ok_or("invalid reference flags")? & mask;
        let actual_flags = word(&actual["flags"]).map(|flags| flags & mask);
        // The runtime's defined mask tracks arithmetic flags. DF is always defined.
        const DIRECTION_FLAG: u32 = 0x400;
        let defined = word(&actual["defined_flags"]).unwrap_or(0) | DIRECTION_FLAG;
        if defined & mask != mask || actual_flags != Some(want) {
            return Ok(Some(json!({"field":"flags", "mask":mask, "expected":want,
                                  "actual":actual_flags, "actual_defined_mask":defined})));
        }
    }
    compare_dumps(
        reference["dumps"]
            .as_array()
            .ok_or("invalid reference dumps")?,
        &actual["dumps"],
    )
}

fn replay(args: &ReplayInput) -> Result<Value> {
    let mut reference_doc = document(&args.reference, "win2win.function-reference.v1")?;
    if reference_doc["image_sha256"] != sha256(&args.image)? {
        return Err("reference image SHA-256 does not match the supplied image".into());
    }
    let modules = args
        .module
        .iter()
        .map(|path| sha256(path))
        .collect::<Result<Vec<_>>>()?;
    if reference_doc["module_sha256"] != json!(modules) {
        return Err("reference module SHA-256 list does not match the supplied modules".into());
    }
    let reference = cases(&mut reference_doc)?;
    let fixture = fixture_cases(&fs::read_to_string(&args.fixture)?)?;
    if fixture.len() != reference.len() {
        return Err(format!(
            "case count: reference={}, fixture={}",
            reference.len(),
            fixture.len()
        )
        .into());
    }
    for state in &reference {
        validate_reference(state)?;
    }
    // The low-level batch runner retains scratch mappings between states.
    // Start a fresh process for every fixture case and runner.
    let temp = tempfile::tempdir()?;
    let mut rows = Vec::new();
    let mut passed = 0;
    for (index, (reference, input)) in reference.iter().zip(fixture).enumerate() {
        let input_path = temp.path().join(format!("{index}.spec"));
        fs::write(&input_path, input)?;
        let checked = run(
            &args.checked,
            args,
            &input_path,
            &temp.path().join(format!("checked-{index}.json")),
        )?;
        let optimized = run(
            &args.optimized,
            args,
            &input_path,
            &temp.path().join(format!("optimized-{index}.json")),
        )?;
        let checked_delta = first_difference(reference, &checked)?;
        let optimized_delta = first_difference(reference, &optimized)?;
        passed += usize::from(checked_delta.is_none() && optimized_delta.is_none());
        rows.push(json!({"case":index, "entry":reference["entry"],
            "checked":{"first_divergence":checked_delta},
            "optimized":{"first_divergence":optimized_delta}}));
    }
    Ok(
        json!({"schema":"win2win.function-replay.v1","passed":passed,
              "failed":reference.len()-passed,"cases":rows}),
    )
}

fn run_input(args: Args) -> Result<bool> {
    let (report, passed) = if let Some(path) = args.suite {
        let mut reports = Vec::new();
        let mut passed = 0;
        let mut failed = 0;
        let mut errors = 0;
        for (name, input) in suite_inputs(&path)? {
            match replay(&input) {
                Ok(report) => {
                    passed += report["passed"].as_u64().unwrap_or_default();
                    failed += report["failed"].as_u64().unwrap_or_default();
                    reports.push(json!({"name":name,"report":report}));
                }
                Err(error) => {
                    errors += 1;
                    reports.push(json!({"name":name,"error":error.to_string()}));
                }
            }
        }
        (
            json!({"schema":"win2win.function-suite-results.v1","passed":passed,
                "failed":failed,"errors":errors,"fixtures":reports}),
            failed == 0 && errors == 0,
        )
    } else {
        let report = replay(&ReplayInput {
            fixture: args.fixture.ok_or("missing --fixture")?,
            reference: args.reference.ok_or("missing --reference")?,
            image: args.image.ok_or("missing --image")?,
            module: args.module,
            checked: args.checked.ok_or("missing --checked")?,
            optimized: args.optimized.ok_or("missing --optimized")?,
        })?;
        let passed = report["failed"] == 0;
        (report, passed)
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(passed)
}

fn main() -> ExitCode {
    match run_input(Args::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("function replay: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_fixture_cases_and_rejects_unknown_directives() {
        assert_eq!(
            fixture_cases("# comment\nentry 0x401000\n---\nentry 0x401004\n").unwrap(),
            ["entry 0x401000\n", "entry 0x401004\n"]
        );
        assert!(fixture_cases("entry 0x401000\nmap 4096\n").is_err());
        assert!(fixture_cases("entry 0x401000\n---").is_err());
    }

    #[test]
    fn reports_first_byte_address_and_requires_masked_flags_to_be_defined() {
        let expected = json!({"entry":1,"ok":true,"eip":2,"regs":[0,0,0,0,0,0,0,0],
            "flags":0,"flags_mask":64,"dumps":[{"address":4096,"hex":"003355"}]});
        let mut actual = json!({"entry":1,"ok":true,"eip":2,"regs":[0,0,0,0,0,0,0,0],
            "flags":0,"defined_flags":64,"dumps":[{"address":4096,"hex":"00aaff"}]});
        validate_reference(&expected).unwrap();
        let diff = first_difference(&expected, &actual).unwrap().unwrap();
        assert_eq!(diff["address"], 4097);
        assert_eq!(diff["expected"], 51);
        actual["defined_flags"] = json!(0);
        assert_eq!(
            first_difference(&expected, &actual).unwrap().unwrap()["field"],
            "flags"
        );
        actual["entry"] = json!(7);
        assert_eq!(
            first_difference(&expected, &actual).unwrap().unwrap()["field"],
            "entry"
        );
    }

    #[test]
    fn compares_direction_flag_outside_arithmetic_defined_mask() {
        let expected = json!({"entry":1,"ok":true,"eip":2,"regs":[0,0,0,0,0,0,0,0],
            "flags":0,"flags_mask":0x400,"dumps":[]});
        let mut actual = expected.clone();
        actual["defined_flags"] = json!(0x8d5);
        assert!(first_difference(&expected, &actual).unwrap().is_none());
        actual["flags"] = json!(0x400);
        let diff = first_difference(&expected, &actual).unwrap().unwrap();
        assert_eq!(diff["field"], "flags");
        assert_eq!(diff["actual"], 0x400);
    }

    #[test]
    fn stub_calls_compare_order_arguments_and_count() {
        let first =
            json!({"target":10,"return_address":11,"esp":4096,"ecx":23,"edx":42,"args":[7]});
        let second =
            json!({"target":12,"return_address":13,"esp":4096,"ecx":23,"edx":42,"args":[9]});
        let expected = json!({"entry":1,"ok":true,"eip":2,"regs":[0,0,0,0,0,0,0,0],
            "dumps":[],"stub_calls":[first.clone(),second.clone()]});
        validate_reference(&expected).unwrap();
        assert!(first_difference(&expected, &expected).unwrap().is_none());
        let mut actual = expected.clone();
        actual["stub_calls"] = json!([second, first]);
        let diff = first_difference(&expected, &actual).unwrap().unwrap();
        assert_eq!(diff["field"], "stub_call");
        assert_eq!(diff["index"], 0);
        actual["stub_calls"] = json!([]);
        assert_eq!(
            first_difference(&expected, &actual).unwrap().unwrap()["field"],
            "stub_call_count"
        );
        actual["stub_calls"] = json!([{}]);
        assert!(validate_reference(&actual).is_err());
    }

    #[test]
    fn checks_optional_fault_access() {
        let expected = json!({"entry":1,"ok":false,"eip":3,"regs":[0,0,0,0,0,0,0,0],
            "fault_kind":"memory","fault_address":99,"fault_access":"write","dumps":[]});
        validate_reference(&expected).unwrap();
        let mut actual = expected.clone();
        actual["fault_access"] = json!("read");
        assert_eq!(
            first_difference(&expected, &actual).unwrap().unwrap()["field"],
            "fault_access"
        );
        assert!(first_difference(&expected, &expected).unwrap().is_none());
        actual["fault_access"] = json!("unknown");
        assert!(validate_reference(&actual).is_err());
    }

    #[test]
    fn expected_fault_must_match_kind_address_and_saved_instruction() {
        let expected = json!({"entry":1,"ok":false,"eip":3,"regs":[0,0,0,0,0,0,0,0],
            "fault_kind":"memory","fault_address":99,"dumps":[]});
        validate_reference(&expected).unwrap();
        assert!(first_difference(&expected, &expected).unwrap().is_none());
        let mut actual = expected.clone();
        actual["fault_address"] = json!(100);
        assert_eq!(
            first_difference(&expected, &actual).unwrap().unwrap()["field"],
            "fault_address"
        );
    }
}

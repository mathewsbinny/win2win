use clap::Parser;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(about = "Validate isolated candidate entries and compile a proposed runtime profile")]
struct Args {
    #[arg(long)]
    image: PathBuf,
    #[arg(long)]
    module: Vec<PathBuf>,
    #[arg(long)]
    candidates: PathBuf,
    #[arg(long)]
    profile: PathBuf,
    #[arg(long)]
    evidence_dir: PathBuf,
    #[arg(long)]
    tool: Option<PathBuf>,
    #[arg(long, default_value_t = 100000, value_parser = clap::value_parser!(u32).range(1..))]
    max_instructions: u32,
    #[arg(long)]
    out_profile: PathBuf,
    #[arg(long)]
    report: PathBuf,
}

struct Image {
    path: PathBuf,
    name: String,
    sha256: String,
    base: u64,
    size: u64,
}

pub(crate) fn read_json(path: &Path) -> Result<Value> {
    let bytes = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()).into())
}

fn write_json_atomic(path: &Path, value: &Value) -> Result<()> {
    let parent = path.parent().ok_or("output path has no parent")?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(file.as_file_mut(), value)?;
    writeln!(file)?;
    file.persist(path)?;
    Ok(())
}

fn resolve(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                return Ok(resolve(parent)?.join(name));
            }
            Err(error)
        }
        Err(error) => Err(error),
    }
}

fn path_text(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(local) = text.strip_prefix(r"\\?\") {
            if local.as_bytes().get(1) == Some(&b':') {
                return local.to_owned();
            }
        }
    }
    text.into_owned()
}

fn path_key(path: &Path) -> String {
    let text = path_text(path);
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text
    }
}

fn address(value: &Value) -> Result<u32> {
    if let Some(text) = value.as_str() {
        let text = text.trim().trim_start_matches('+');
        let (radix, digits) = match text.get(..2).map(str::to_ascii_lowercase).as_deref() {
            Some("0x") => (16, &text[2..]),
            Some("0o") => (8, &text[2..]),
            Some("0b") => (2, &text[2..]),
            _ => (10, text),
        };
        return u32::from_str_radix(&digits.replace('_', ""), radix)
            .map_err(|_| "candidate address must be uint32".into());
    }
    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(|| {
            "candidate address must be an unsigned 32-bit integer or numeric string".into()
        })
}

fn missed_edge_candidates(path: &Path, primary_sha: &str) -> Result<BTreeMap<u32, Value>> {
    let mut predecessors = BTreeMap::<u32, BTreeSet<Option<u32>>>::new();
    for (index, line) in fs::read_to_string(path)?.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parse = || -> Result<(u32, Option<u32>)> {
            let row: Value = serde_json::from_str(line)?;
            if row["schema"] != "win2win.missed-edge.v1" {
                return Err("expected win2win.missed-edge.v1 record".into());
            }
            if let Some(digest) = row.get("input_sha256") {
                let sha = digest
                    .as_str()
                    .filter(|text| {
                        text.len() == 64
                            && text
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    })
                    .ok_or("invalid missed-edge input SHA-256")?;
                if sha != primary_sha {
                    return Err("missed-edge input SHA-256 mismatch".into());
                }
            }
            let pc = |value: &Value| -> Result<u32> {
                value
                    .as_u64()
                    .and_then(|number| u32::try_from(number).ok())
                    .ok_or_else(|| "guest PC must be uint32".into())
            };
            let target = pc(&row["target_guest_pc"])?;
            let source = row
                .get("previous_guest_pc")
                .ok_or("missing previous_guest_pc")?;
            Ok((target, (!source.is_null()).then(|| pc(source)).transpose()?))
        };
        let (target, source) =
            parse().map_err(|error| format!("{}:{}: {error}", path.display(), index + 1))?;
        predecessors.entry(target).or_default().insert(source);
    }
    Ok(predecessors
        .into_iter()
        .map(|(va, sources)| {
            let observed_pcs: Vec<_> = sources.iter().flatten().copied().collect();
            (
                va,
                json!({
                    "va": va,
                    "observed_previous_guest_pcs": observed_pcs,
                    "observed_without_previous_guest_pc": sources.contains(&None),
                }),
            )
        })
        .collect())
}

fn load_candidates(path: &Path, primary_sha: &str) -> Result<BTreeMap<u32, Value>> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if extension.eq_ignore_ascii_case("jsonl") {
        return missed_edge_candidates(path, primary_sha);
    }
    let rows = if extension.eq_ignore_ascii_case("json") {
        let input = read_json(path)?;
        let rows = if input.is_object() {
            &input["candidates"]
        } else {
            &input
        };
        rows.as_array()
            .ok_or("candidate JSON must be a list or an object with a candidates list")?
            .clone()
    } else {
        let mut rows = Vec::new();
        for (index, line) in fs::read_to_string(path)?.lines().enumerate() {
            let text = line.split('#').next().unwrap_or_default().trim();
            if !text.is_empty() {
                let value = address(&json!(text))
                    .map_err(|error| format!("{}:{}: {error}", path.display(), index + 1))?;
                rows.push(json!(value));
            }
        }
        rows
    };

    let mut candidates = BTreeMap::new();
    for mut row in rows {
        let va = if row.is_object() {
            address(&row["va"])?
        } else {
            address(&row)?
        };
        if !row.is_object() {
            row = json!({});
        }
        row["va"] = json!(va);
        for field in ["cfg", "coverage"] {
            if !row[field].is_null() {
                let text = row[field].as_str().ok_or("evidence path must be text")?;
                if !text.is_empty() {
                    let candidate_dir = path.parent().ok_or("candidate file has no parent")?;
                    row[field] = json!(path_text(&resolve(&candidate_dir.join(text))?));
                }
            }
        }
        if let Some(previous) = candidates.insert(va, row.clone()) {
            if previous != row {
                return Err(format!("conflicting duplicate candidate: 0x{va:08X}").into());
            }
        }
    }
    Ok(candidates)
}

fn load_images(paths: impl IntoIterator<Item = PathBuf>) -> Result<Vec<Image>> {
    let mut images = Vec::new();
    let mut identities = BTreeSet::new();
    let mut names = BTreeMap::new();
    for path in paths {
        let bytes = fs::read(&path)?;
        let invalid = |description: &str| format!("{} {description}", path.display());
        let read16 = |at| {
            bytes
                .get(at..at + 2)
                .map(|b: &[u8]| u16::from_le_bytes([b[0], b[1]]))
        };
        let read32 = |at| {
            bytes
                .get(at..at + 4)
                .map(|b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        if bytes.len() < 0x40 || !bytes.starts_with(b"MZ") {
            return Err(invalid("is not a PE image").into());
        }
        let pe = u64::from(read32(0x3c).expect("DOS header was checked"));
        if pe + 24 > bytes.len() as u64 || &bytes[pe as usize..pe as usize + 4] != b"PE\0\0" {
            return Err(invalid("has an invalid PE header").into());
        }
        let optional = pe as usize + 24;
        let optional_size = read16(optional - 4).expect("COFF header was checked") as usize;
        if optional_size < 60 || optional_size > bytes.len() - optional {
            return Err(invalid("has a truncated PE optional header").into());
        }
        if read16(optional) != Some(0x10b) {
            return Err(invalid("is not PE32").into());
        }
        let base = u64::from(read32(optional + 28).expect("optional header was checked"));
        let size = u64::from(read32(optional + 56).expect("optional header was checked"));
        if size == 0 || base + size > (1 << 32) {
            return Err(invalid("has an invalid preferred image range").into());
        }
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        if !identities.insert((sha256.clone(), base, size)) {
            continue;
        }
        let name = path
            .file_name()
            .ok_or("image path has no filename")?
            .to_string_lossy()
            .into_owned();
        if names
            .insert(name.to_lowercase(), sha256.clone())
            .is_some_and(|old| old != sha256)
        {
            return Err(format!("ambiguous module name: {name}").into());
        }
        images.push(Image {
            path,
            name,
            sha256,
            base,
            size,
        });
    }
    let mut sorted: Vec<_> = images.iter().collect();
    sorted.sort_unstable_by_key(|image| (image.base, image.size));
    for pair in sorted.windows(2) {
        let (left, right) = (pair[0], pair[1]);
        if right.base < left.base + left.size {
            return Err(format!(
                "overlapping preferred image ranges: {} and {}",
                left.name, right.name
            )
            .into());
        }
    }
    Ok(images)
}

fn evidence_paths(row: &Value, va: u32, directory: &Path) -> Result<(PathBuf, PathBuf)> {
    let path = |field| {
        let output = row[field]
            .as_str()
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| directory.join(format!("{va:08x}.{field}.json")));
        resolve(&output)
    };
    Ok((path("cfg")?, path("coverage")?))
}

fn run_evidence(
    tool: &Path,
    image: &Image,
    va: u32,
    maximum: u32,
    cfg: &Path,
    coverage: &Path,
) -> Result<Vec<Value>> {
    let mut results = Vec::new();
    for (operation, output) in [("cfg", cfg), ("coverage", coverage)] {
        fs::create_dir_all(output.parent().ok_or("evidence path has no parent")?)?;
        match fs::remove_file(output) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let status = Command::new(tool)
            .arg(operation)
            .arg(&image.path)
            .arg(output)
            .args([
                "--entry",
                &format!("0x{va:x}"),
                "--max-instructions",
                &maximum.to_string(),
            ])
            .status()?;
        results.push(json!({"command": operation, "status": status.code().unwrap_or(-1)}));
    }
    Ok(results)
}

fn validate(va: u32, image: &Image, cfg: &Value, coverage: &Value) -> Vec<&'static str> {
    let has_items =
        |value: &Value| !value.is_null() && value.as_array().is_none_or(|items| !items.is_empty());
    let mut reasons = Vec::new();
    for (reject, reason) in [
        (cfg["schema"] != "win2win.cfg.v1", "unknown CFG schema"),
        (
            coverage["schema"] != "win2win.coverage.v1",
            "unknown coverage schema",
        ),
        (cfg["budget_exhausted"] == true, "CFG budget exhausted"),
        (
            coverage["budget_exhausted"] == true,
            "coverage budget exhausted",
        ),
        (has_items(&cfg["diagnostics"]), "CFG discovery diagnostics"),
        (
            has_items(&coverage["discovery_diagnostics"]),
            "coverage discovery diagnostics",
        ),
        (
            has_items(&coverage["unsupported_forms"]),
            "unsupported instruction forms",
        ),
    ] {
        if reject {
            reasons.push(reason);
        }
    }
    if let Some(layout) = cfg["image"].as_object() {
        if layout.get("image_base").and_then(Value::as_u64) != Some(image.base)
            || layout.get("image_size").and_then(Value::as_u64) != Some(image.size)
        {
            reasons.push("CFG image layout mismatch");
        }
    }
    if let Some(images) = coverage.get("images") {
        if !images.as_array().is_some_and(|rows| {
            rows.iter().any(|row| {
                row["input_sha256"] == image.sha256
                    && row["base"] == image.base
                    && row["size"] == image.size
            })
        }) {
            reasons.push("coverage image identity mismatch");
        }
    }
    if [cfg, coverage]
        .iter()
        .any(|report| report.get("entry").is_some_and(|entry| *entry != va))
    {
        reasons.push("isolated entry mismatch");
    }
    let instructions = cfg["instructions"].as_array();
    if !instructions.is_some_and(|rows| rows.iter().any(|row| row["address"] == va)) {
        reasons.push("candidate entry was not admitted");
    }
    match (
        coverage["admitted_instructions"].as_u64(),
        coverage["supported_instruction_forms"].as_u64(),
    ) {
        (Some(count), Some(supported)) if count > 0 && supported <= count => {
            if count != instructions.map_or(0, Vec::len) as u64 {
                reasons.push("CFG and coverage instruction counts differ");
            }
            if supported != count {
                reasons.push("not every admitted instruction is supported");
            }
        }
        _ => reasons.push("invalid coverage instruction counts"),
    }
    reasons
}

fn validate_candidate(
    args: &Args,
    va: u32,
    image: &Image,
    row: &Value,
    result: &mut Value,
) -> Result<bool> {
    let (cfg, coverage) = evidence_paths(row, va, &args.evidence_dir)?;
    let commands = match &args.tool {
        Some(tool) => run_evidence(tool, image, va, args.max_instructions, &cfg, &coverage)?,
        None => Vec::new(),
    };
    let successful = commands.iter().all(|row| row["status"] == 0);
    result["commands"] = json!(commands);
    if !cfg.is_file() || !coverage.is_file() {
        return Err("isolated CFG/coverage evidence is missing".into());
    }
    let cfg_report = read_json(&cfg)?;
    let coverage_report = read_json(&coverage)?;
    if !cfg_report.is_object() || !coverage_report.is_object() {
        return Err("CFG and coverage evidence must be JSON objects".into());
    }
    let reasons = validate(va, image, &cfg_report, &coverage_report);
    let accepted = reasons.is_empty() && successful;
    result["cfg"] = json!(path_text(&cfg));
    result["coverage"] = json!(path_text(&coverage));
    result["reasons"] = json!(reasons);
    Ok(accepted)
}

fn compile(mut args: Args) -> Result<()> {
    args.profile = args.profile.canonicalize()?;
    args.candidates = args.candidates.canonicalize()?;
    args.tool = args.tool.map(|tool| tool.canonicalize()).transpose()?;
    args.evidence_dir = resolve(&args.evidence_dir)?;
    args.out_profile = resolve(&args.out_profile)?;
    args.report = resolve(&args.report)?;
    let paths = std::iter::once(&args.image)
        .chain(&args.module)
        .map(|path| path.canonicalize())
        .collect::<io::Result<Vec<_>>>()?;
    let mut destinations: BTreeSet<_> = paths
        .iter()
        .chain([&args.profile, &args.candidates])
        .chain(args.tool.iter())
        .map(|path| path_key(path))
        .collect();
    let images = load_images(paths)?;
    let primary_sha = &images[0].sha256;
    let profile = read_json(&args.profile)?;
    if !matches!(
        profile["schema"].as_str(),
        Some("win2win.runtime-profile.v1" | "winrecomp.runtime-profile.v1")
    ) {
        return Err("unknown runtime profile schema".into());
    }
    if profile["sha256"] != *primary_sha {
        return Err("profile/input SHA-256 mismatch".into());
    }
    let bad_seed = "profile seeds must be uint32 addresses";
    let existing: BTreeSet<u32> = profile["seeds"]
        .as_array()
        .ok_or(bad_seed)?
        .iter()
        .map(|seed| {
            seed.as_u64()
                .and_then(|number| u32::try_from(number).ok())
                .ok_or(bad_seed)
        })
        .collect::<std::result::Result<_, _>>()?;
    let candidates = load_candidates(&args.candidates, primary_sha)?;

    for output in [&args.out_profile, &args.report] {
        if !destinations.insert(path_key(output)) {
            return Err(format!(
                "output aliases another input or output: {}",
                output.display()
            )
            .into());
        }
    }
    for (&va, row) in &candidates {
        if existing.contains(&va) {
            continue;
        }
        let (cfg, coverage) = evidence_paths(row, va, &args.evidence_dir)?;
        for path in [cfg, coverage] {
            let key = path_key(&path);
            if (args.tool.is_some() && !destinations.insert(key.clone()))
                || key == path_key(&args.out_profile)
                || key == path_key(&args.report)
            {
                return Err(format!(
                    "evidence aliases another input or output: {}",
                    path.display()
                )
                .into());
            }
        }
    }

    let mut accepted = BTreeSet::new();
    let mut already_present = 0;
    let mut rejected = 0;
    let mut results = Vec::new();
    for (va, row) in candidates {
        let mut result = json!({"va": va, "va_hex": format!("0x{va:08X}")});
        for field in [
            "observed_previous_guest_pcs",
            "observed_without_previous_guest_pc",
        ] {
            if let Some(observations) = row.get(field) {
                result[field] = observations.clone();
            }
        }
        let image = images
            .iter()
            .find(|image| (image.base..image.base + image.size).contains(&u64::from(va)));
        if let Some(image) = image {
            result["image"] = json!(image.name);
            result["image_sha256"] = json!(image.sha256);
            if existing.contains(&va) {
                result["status"] = json!("already-present");
                already_present += 1;
            } else {
                match validate_candidate(&args, va, image, &row, &mut result) {
                    Ok(true) => {
                        result["status"] = json!("accepted");
                        accepted.insert(va);
                    }
                    outcome => {
                        result["status"] = json!("rejected");
                        if let Err(error) = outcome {
                            result["reasons"] = json!([error.to_string()]);
                        }
                        rejected += 1;
                    }
                }
            }
        } else {
            result["status"] = json!("rejected");
            result["reasons"] = json!(["candidate belongs to no image"]);
            rejected += 1;
        }
        results.push(result);
    }
    let seeds: Vec<_> = existing.union(&accepted).copied().collect();
    let proposed =
        json!({"schema": "win2win.runtime-profile.v1", "sha256": primary_sha, "seeds": seeds});
    let report = json!({
        "schema": "win2win.seed-batch-report.v1", "primary_sha256": primary_sha,
        "existing_seed_count": existing.len(), "candidate_count": results.len(),
        "accepted_count": accepted.len(), "already_present_count": already_present,
        "rejected_count": rejected, "proposed_seed_count": seeds.len(), "results": results,
    });
    write_json_atomic(&args.out_profile, &proposed)?;
    write_json_atomic(&args.report, &report)?;
    println!(
        "seed batch: {} accepted, {already_present} already present, {rejected} rejected",
        accepted.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    match compile(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("compile_seed_batch: {error}");
            ExitCode::FAILURE
        }
    }
}

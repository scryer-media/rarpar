//! `test-corpus build | verify | fetch | publish`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use super::http::{self, Download};
use super::ledger::{Finding, Ledger, Source};
use super::lock::Lock;
use super::manifest::{Manifest, Provenance, ToolchainLock};
use super::profiles::ProfilesFile;
use super::sigstore;
use super::sigv4::S3Credentials;
use super::{
    LEDGER_FILE, LOCK_FILE, MANIFESTS_PREFIX, OBJECTS_PREFIX, PROFILES_FILE, Result,
    TOOLCHAINS_FILE, blake3_bytes, digest_file, fail, glob, next_path, next_string, repo_path,
    write_atomic,
};

pub(crate) fn run(args: Vec<OsString>) -> Result<()> {
    let root = crate::workspace_root();
    let mut args = args.into_iter();
    let command = args.next().and_then(|arg| arg.into_string().ok());
    match command.as_deref() {
        Some("build") => build(&root, args.collect()),
        Some("generate") => super::generate::run(&root, args.collect()),
        Some("paths") => super::generate::paths(&root, args.collect()),
        Some("bench-pins") => super::bench_pins::run(&root, args.collect()),
        Some("verify") => verify(&root, args.collect()),
        Some("fetch") => fetch(&root, args.collect()),
        Some("hydrate") => hydrate(&root, args.collect()),
        Some("sign") => sign(args.collect()),
        Some("publish") => publish(&root, args.collect()),
        Some("-h" | "--help") | None => {
            print_usage();
            Ok(())
        }
        Some(other) => fail(format!("unknown test-corpus command {other:?}")),
    }
}

pub(crate) fn print_usage() {
    eprintln!(
        "\
Usage:
  cargo run -p xtask -- test-corpus generate [--jobs N] [--only GENERATOR]... [--imports-only] [--assemble]
      Produce the whole corpus from its recipes: run every generator on the
      pinned toolchain images, fetch every upstream import at its pinned commit,
      require the produced tree to be exactly the ledger's path set, and refresh
      the ledger's sizes and digests. REWRITES the fixture tree and
      test-corpus/sources.json. --only runs named generators and skips the
      upstreams, the path-set check and the ledger refresh; --imports-only
      fetches the upstream imports and runs no recipe. --assemble runs no
      generator at all: it holds a tree the per-generator jobs produced to the
      ledger's exact path set and refreshes the sizes and digests.
  cargo run -p xtask -- test-corpus paths [--generator NAME]... [--upstreams] [--all] [--verify] [--out FILE]
      The ledger's repository-relative paths for one part of the corpus: what a
      generation job removes before its recipe runs and hands on afterwards.
      --verify additionally requires every selected path to be present as
      produced bytes (never a Git LFS pointer) and nothing outside the ledger to
      have been produced.
  cargo run -p xtask -- test-corpus bench-pins [--out FILE]
      Recompute the benchmark corpus's fixture_sha256 pins the way the Go
      harness does — SHA-256, because that is what the benchmark corpus's own
      contract specifies — and print old -> new for
      bench/rarpar-bench/config/corpus.json. Reads the fixture bytes.
  cargo run -p xtask -- test-corpus build [--out DIR] [--update-ledger]
      Validate test-corpus/sources.json against the tree and the toolchain lock,
      resolve profiles, and write DIR/manifest.json, DIR/manifest.blake3,
      DIR/provenance.json and DIR/objects.tsv (default DIR: target/test-corpus/build).
      --update-ledger refreshes sizes/digests of paths already in the ledger.
  cargo run -p xtask -- test-corpus verify [--require-signature] [--offline] [--all-present] [--upstreams] [--candidate]
      Check ledger vs tree, recompute the manifest and compare it to the lock,
      verify the published manifest's Sigstore bundle (with cosign), and with
      --upstreams re-fetch every public upstream import at its pinned commit.
      What the tree declares and the pinned manifest does not carry — ledger
      paths, and the generators, profiles and toolchain lock entries nothing
      published depends on — is *pending first publication* and exempt until
      a revision containing it is published. --candidate validates an unpublished revision (what the
      publish workflow assembles): the tree must be exactly the ledger, and
      the previous revision's lock is not compared against.
  cargo run -p xtask -- test-corpus fetch --profile NAME [--profile NAME]... [--check] [--parallel N]
      Hydrate the named profiles from the locked manifest into the tree,
      verifying every object digest. Fails before Cargo when anything is missing.
  cargo run -p xtask -- test-corpus hydrate --profile NAME [--profile NAME]... [--parallel N]
      What CI runs before Cargo: `fetch` of the named profiles from the
      published manifest test-corpus/lock.json pins. Every fixture is
      digest-checked and a shortfall fails before any test.
  cargo run -p xtask -- test-corpus sign --dir DIR
      Sign DIR/manifest.json and DIR/provenance.json keyless with cosign under
      the ambient OIDC identity (publish workflow only).
  cargo run -p xtask -- test-corpus publish --dir DIR --base-url URL --s3-endpoint URL [--bucket NAME]
      Upload objects, manifest, provenance and their Sigstore bundles from a
      build directory (publish workflow only; credentials from
      R2_CORPUS_ACCESS_KEY_ID / R2_CORPUS_SECRET_ACCESS_KEY)."
    );
}

// -------------------------------------------------------------- hydrate ----

/// The one hydration entry point CI and developers use. While the lock pins
/// no published manifest it pulls the same profiles through Git LFS (the
/// legacy transport) and verifies every file against the ledger; once a
/// manifest is pinned it is `fetch`. Either way, a fixture that is missing,
/// still a pointer, or has the wrong digest fails the step before any test.
fn hydrate(root: &Path, args: Vec<OsString>) -> Result<()> {
    let mut profiles: Vec<String> = Vec::new();
    let mut parallel = 8usize;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--profile") => profiles.push(next_string(&mut iter, "--profile")?),
            Some("--parallel") => {
                parallel = next_string(&mut iter, "--parallel")?
                    .parse()
                    .map_err(|_| super::error("--parallel must be a positive integer"))?;
            }
            Some("-h" | "--help") => {
                print_usage();
                return Ok(());
            }
            _ => return fail(format!("unknown hydrate option {arg:?}")),
        }
    }
    if profiles.is_empty() {
        return fail("hydrate requires at least one --profile");
    }
    let lock = Lock::load(&repo_path(root, LOCK_FILE))?;
    if lock.is_unpublished() {
        // There is deliberately no fallback here. Git LFS was the bridge
        // transport while no corpus had been published; it is gone, and the
        // corpus hydrates only from a published, signed revision the lock
        // pins. An empty lock is a broken repository state, not a mode.
        return fail(
            "test-corpus/lock.json pins no published manifest, so there is nothing to hydrate \
             from: the corpus exists only as its published, signed revisions. Pin one through \
             a reviewed PR, or produce a tree locally with `test-corpus generate`.",
        );
    }
    let mut forwarded: Vec<OsString> = Vec::new();
    for profile in &profiles {
        forwarded.push("--profile".into());
        forwarded.push(profile.into());
    }
    forwarded.push("--parallel".into());
    forwarded.push(parallel.to_string().into());
    fetch(root, forwarded)
}

// ----------------------------------------------------------------- sign ----

fn sign(args: Vec<OsString>) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--dir") => dir = Some(next_path(&mut iter, "--dir")?),
            Some("-h" | "--help") => {
                print_usage();
                return Ok(());
            }
            _ => return fail(format!("unknown sign option {arg:?}")),
        }
    }
    let dir = dir.ok_or_else(|| super::error("--dir is required"))?;
    if !sigstore::cosign_available() {
        return fail("cosign is not installed (install cosign, or set RARPAR_COSIGN)");
    }
    let manifest_blake3 = fs::read_to_string(dir.join("manifest.blake3"))?
        .trim()
        .to_owned();
    let manifest_bytes = fs::read(dir.join("manifest.json"))?;
    if blake3_bytes(&manifest_bytes) != manifest_blake3 {
        return fail("manifest.json does not hash to manifest.blake3; rebuild before signing");
    }
    for document in ["manifest.json", "provenance.json"] {
        let blob = dir.join(document);
        let bundle = dir.join(format!("{document}.sigstore.json"));
        sigstore::sign_blob(&blob, &bundle)?;
        println!(
            "test-corpus sign: {} -> {}",
            blob.display(),
            bundle.display()
        );
    }
    Ok(())
}

pub(crate) fn report(findings: &[Finding], what: &str) -> Result<()> {
    if findings.is_empty() {
        return Ok(());
    }
    let mut lines: Vec<String> = findings.iter().map(ToString::to_string).collect();
    lines.sort();
    lines.dedup();
    fail(format!(
        "{what}: {} problem(s)\n  {}",
        lines.len(),
        lines.join("\n  ")
    ))
}

/// Everything the tree says about the corpus, loaded and structurally valid.
struct Inputs {
    ledger: Ledger,
    profiles: ProfilesFile,
    lock: ToolchainLock,
    lock_blake3: String,
}

/// What the tree declares that the pinned manifest does not carry — and by
/// definition cannot, since the manifest describes the published revision.
/// A fixture-adding PR ledgers the fixture, the generator that writes it, the
/// profile (or the include pattern) that selects it and the toolchain lock
/// entry it needs; none of those exist published until the next revision
/// is. Each is exempt from the comparison on one condition: nothing already
/// published depends on it. A published path attributed to an unpublished
/// generator or toolchain, or selected by an unpublished profile, is a real
/// inconsistency rather than a fixture in flight, and stays a problem.
#[derive(Default)]
struct Pending {
    paths: BTreeSet<String>,
    generators: BTreeSet<String>,
    profiles: BTreeSet<String>,
    toolchains: BTreeSet<String>,
    /// The lock digest the published manifest recorded. Substituted into the
    /// comparison manifest only when the lock gained pending entries, since
    /// any such gain moves the digest; the pinned sources the manifest
    /// carries still catch an existing entry that changed underneath it.
    published_lock_blake3: Option<String>,
}

impl Pending {
    fn against(inputs: &Inputs, published: &Manifest, problems: &mut Vec<String>) -> Self {
        let published_paths: BTreeSet<&str> = published
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        let mut pending = Pending::default();
        for entry in &inputs.ledger.files {
            if !published_paths.contains(entry.path.as_str()) {
                pending.paths.insert(entry.path.clone());
            }
        }
        for name in inputs.ledger.generators.keys() {
            if !published.generators.contains_key(name) {
                pending.generators.insert(name.clone());
            }
        }
        for name in inputs.profiles.profiles.keys() {
            if !published.profiles.contains_key(name) {
                pending.profiles.insert(name.clone());
            }
        }
        let published_toolchains = published.toolchains.ids();
        for id in inputs.lock.ids() {
            if !published_toolchains.contains(&id) {
                pending.toolchains.insert(id);
            }
        }
        if !pending.toolchains.is_empty() {
            pending.published_lock_blake3 = Some(published.toolchains.lock_blake3.clone());
        }

        // Nothing published may depend on anything pending.
        for entry in &inputs.ledger.files {
            if pending.paths.contains(&entry.path) {
                continue;
            }
            if let Source::Generated {
                generator,
                toolchains,
                ..
            } = &entry.source
            {
                if pending.generators.contains(generator) {
                    problems.push(format!(
                        "{}: published path names generator {generator:?}, which the pinned \
                         manifest does not carry",
                        entry.path
                    ));
                }
                for id in toolchains {
                    if pending.toolchains.contains(id) {
                        problems.push(format!(
                            "{}: published path names toolchain {id:?}, which the pinned \
                             manifest does not carry",
                            entry.path
                        ));
                    }
                }
            }
        }
        for (name, generator) in &inputs.ledger.generators {
            if pending.generators.contains(name) {
                continue;
            }
            for id in &generator.toolchains {
                if pending.toolchains.contains(id) {
                    problems.push(format!(
                        "generator {name}: published generator names toolchain {id:?}, which \
                         the pinned manifest does not carry"
                    ));
                }
            }
        }
        for name in &pending.profiles {
            let selected = pending.published_members(inputs, &inputs.profiles.profiles[name]);
            if !selected.is_empty() {
                problems.push(format!(
                    "profile {name}: not in the pinned manifest, yet selects {} published path(s) \
                     ({}, ...)",
                    selected.len(),
                    selected[0]
                ));
            }
        }
        pending
    }

    /// The published (non-pending) ledger paths a profile's include patterns
    /// select, before its excludes.
    fn published_members(
        &self,
        inputs: &Inputs,
        profile: &super::profiles::Profile,
    ) -> Vec<String> {
        inputs
            .ledger
            .files
            .iter()
            .filter(|entry| !self.paths.contains(&entry.path))
            .filter(|entry| {
                profile
                    .include
                    .iter()
                    .any(|pattern| glob::matches(pattern, &entry.path))
            })
            .map(|entry| entry.path.clone())
            .collect()
    }

    fn is_empty(&self) -> bool {
        self.paths.is_empty()
            && self.generators.is_empty()
            && self.profiles.is_empty()
            && self.toolchains.is_empty()
    }

    /// The manifest the tree recomputes with everything pending left out: the
    /// published revision's ledger, generators, profiles and lock, as far as
    /// this tree still agrees with them. A published profile keeps only the
    /// include patterns that select a published path — a pattern added for a
    /// pending fixture root matches nothing published and would otherwise
    /// fail resolution against the reduced ledger.
    fn comparison_manifest(&self, inputs: &Inputs) -> Result<Manifest> {
        let mut ledger = inputs.ledger.clone();
        ledger
            .files
            .retain(|entry| !self.paths.contains(&entry.path));
        ledger
            .generators
            .retain(|name, _| !self.generators.contains(name));
        let mut profiles = inputs.profiles.clone();
        profiles
            .profiles
            .retain(|name, _| !self.profiles.contains(name));
        if !self.paths.is_empty() {
            for profile in profiles.profiles.values_mut() {
                let published: Vec<String> = profile
                    .include
                    .iter()
                    .filter(|pattern| {
                        ledger
                            .files
                            .iter()
                            .any(|entry| glob::matches(pattern, &entry.path))
                    })
                    .cloned()
                    .collect();
                if !published.is_empty() {
                    profile.include = published;
                }
            }
        }
        let mut manifest = Manifest::build(&ledger, &profiles, &inputs.lock, &inputs.lock_blake3)?;
        let toolchains = &mut manifest.toolchains;
        toolchains
            .rar_writers
            .retain(|id, _| !self.toolchains.contains(id));
        if toolchains
            .par3_generator
            .as_ref()
            .is_some_and(|par3| self.toolchains.contains(&par3.id))
        {
            toolchains.par3_generator = None;
        }
        if let Some(lock_blake3) = &self.published_lock_blake3 {
            toolchains.lock_blake3 = lock_blake3.clone();
        }
        Ok(manifest)
    }

    fn report(&self) {
        if self.is_empty() {
            return;
        }
        println!(
            "test-corpus: pending first publication (absent from the pinned manifest; becomes \
             authoritative when the next revision is published):"
        );
        for (what, names) in [
            ("path", &self.paths),
            ("generator", &self.generators),
            ("profile", &self.profiles),
            ("toolchain", &self.toolchains),
        ] {
            for name in names {
                println!("  {what} {name}");
            }
        }
    }
}

fn load_inputs(root: &Path) -> Result<Inputs> {
    let (lock, lock_blake3) = ToolchainLock::load(&repo_path(root, TOOLCHAINS_FILE))?;
    let ledger = Ledger::load(&repo_path(root, LEDGER_FILE))?;
    let profiles = ProfilesFile::load(&repo_path(root, PROFILES_FILE))?;
    report(
        &ledger.validate(&lock),
        "ledger is inconsistent with itself or the toolchain lock",
    )?;
    Ok(Inputs {
        ledger,
        profiles,
        lock,
        lock_blake3,
    })
}

// ---------------------------------------------------------------- build ----

fn build(root: &Path, args: Vec<OsString>) -> Result<()> {
    let mut out = root.join("target").join("test-corpus").join("build");
    let mut update_ledger = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--out") => out = next_path(&mut iter, "--out")?,
            Some("--update-ledger") => update_ledger = true,
            Some("-h" | "--help") => {
                print_usage();
                return Ok(());
            }
            _ => return fail(format!("unknown build option {arg:?}")),
        }
    }
    let mut inputs = load_inputs(root)?;
    if update_ledger {
        let changed = inputs.ledger.refresh_digests(root)?;
        write_atomic(
            &repo_path(root, LEDGER_FILE),
            inputs.ledger.render()?.as_bytes(),
        )?;
        eprintln!("test-corpus: refreshed {changed} ledger digest(s) in {LEDGER_FILE}");
    }
    report(
        &inputs.ledger.check_tree(root, true),
        "tree disagrees with the ledger",
    )?;
    let manifest = Manifest::build(
        &inputs.ledger,
        &inputs.profiles,
        &inputs.lock,
        &inputs.lock_blake3,
    )?;
    let bytes = manifest.canonical_bytes()?;
    let digest = blake3_bytes(&bytes);
    let provenance = Provenance::from_environment(&manifest, &digest, &inputs.lock_blake3);
    let mut provenance_bytes = serde_json::to_vec_pretty(&provenance)?;
    provenance_bytes.push(b'\n');

    fs::create_dir_all(&out)?;
    write_atomic(&out.join("manifest.json"), &bytes)?;
    write_atomic(
        &out.join("manifest.blake3"),
        format!("{digest}\n").as_bytes(),
    )?;
    write_atomic(&out.join("provenance.json"), &provenance_bytes)?;
    // objects.tsv: "<blake3>\t<repo path>" for every file, so the publisher and
    // a human can see exactly what a publication uploads.
    let mut objects = String::new();
    for file in &manifest.files {
        objects.push_str(&file.blake3);
        objects.push('\t');
        objects.push_str(&file.path);
        objects.push('\n');
    }
    write_atomic(&out.join("objects.tsv"), objects.as_bytes())?;
    println!(
        "test-corpus: manifest {digest} ({} files, {} bytes, {} profiles) written to {}",
        manifest.files.len(),
        manifest.files.iter().map(|file| file.size).sum::<u64>(),
        manifest.profiles.len(),
        out.display()
    );
    for (name, members) in &manifest.profiles {
        println!("  profile {name}: {} files", members.len());
    }
    Ok(())
}

// --------------------------------------------------------------- verify ----

fn verify(root: &Path, args: Vec<OsString>) -> Result<()> {
    let mut require_signature = false;
    let mut offline = false;
    let mut all_present = false;
    let mut upstreams = false;
    let mut candidate = false;
    for arg in args {
        match arg.to_str() {
            Some("--require-signature") => require_signature = true,
            Some("--offline") => offline = true,
            Some("--all-present") => all_present = true,
            Some("--upstreams") => upstreams = true,
            Some("--candidate") => candidate = true,
            Some("-h" | "--help") => {
                print_usage();
                return Ok(());
            }
            _ => return fail(format!("unknown verify option {arg:?}")),
        }
    }
    if candidate && require_signature {
        return fail(
            "--candidate validates a revision that is not published yet, so there is no \
             signature to require; the publish job verifies the signature after uploading",
        );
    }
    let inputs = load_inputs(root)?;
    let lock = Lock::load(&repo_path(root, LOCK_FILE))?;
    let mut problems: Vec<String> = Vec::new();

    // What the tree declares and the pinned manifest does not carry is
    // *pending first publication*: a fixture is added by ledgering it — with
    // the generator that writes it, the profile that selects it and the
    // toolchain lock entry it needs — and then publishing a revision that
    // contains it. Between those two events the entry can be hydrated from
    // nowhere and its recorded digest is not yet authoritative (the publish
    // run refreshes it from the produced bytes). Pending paths are exempt
    // from presence and digest checks, and everything pending is excluded
    // from the manifest recomputed for the lock comparison — the pinned
    // manifest describes the published revision, which by definition does
    // not have them. A candidate revision gets no such grace: its tree must
    // be exactly its ledger. Offline the published manifest is unknowable,
    // so nothing is pending and the strict comparison stands.
    let mut pending = Pending::default();
    let mut published_manifest: Option<Vec<u8>> = None;
    if !candidate && !offline && !lock.is_unpublished() {
        match http::get_to_vec(&lock.manifest.url) {
            Err(err) => problems.push(format!("published manifest unavailable: {err}")),
            Ok(bytes) => {
                match Manifest::parse(&bytes) {
                    Err(err) => problems.push(format!(
                        "published manifest at {} is unreadable: {err}",
                        lock.manifest.url
                    )),
                    Ok(published) => {
                        pending = Pending::against(&inputs, &published, &mut problems);
                    }
                }
                published_manifest = Some(bytes);
            }
        }
    }

    let findings = inputs.ledger.check_tree(root, all_present);
    problems.extend(
        findings
            .iter()
            .filter(|finding| !pending.paths.contains(&finding.path))
            .map(ToString::to_string),
    );
    let blocked = inputs.ledger.blocked();
    for entry in &blocked {
        problems.push(format!("{}: blocked on incomplete provenance", entry.path));
    }
    if upstreams {
        if offline {
            problems.push("--upstreams cannot be satisfied with --offline".to_owned());
        } else {
            let checks = super::upstream::verify_public_upstreams(&inputs.ledger);
            let verified = checks.iter().filter(|check| check.outcome.is_ok()).count();
            for check in &checks {
                if let Err(err) = &check.outcome {
                    problems.push(format!("{} ({}): {err}", check.path, check.upstream));
                }
            }
            println!(
                "test-corpus: {verified} of {} public upstream import(s) re-fetched byte-identical at their pinned commits",
                checks.len()
            );
        }
    }

    if !blocked.is_empty() {
        // The manifest cannot be built; report and stop before touching the lock.
        problems.sort();
        return fail(format!(
            "test-corpus verify: {} problem(s)\n  {}",
            problems.len(),
            problems.join("\n  ")
        ));
    }
    // The recompute-vs-lock comparison holds the *published* subset to the
    // pinned manifest: what is pending cannot be in it by definition, so it
    // is left out of the recomputed manifest for this comparison only. With
    // nothing pending the reduction is the identity.
    let manifest = pending.comparison_manifest(&inputs)?;
    let bytes = manifest.canonical_bytes()?;
    let digest = blake3_bytes(&bytes);
    println!("test-corpus: manifest recomputed from the tree: {digest}");
    pending.report();

    if candidate {
        // A candidate revision is what the publish workflow's assemble job
        // validates: the tree it just gathered, about to become the next
        // published manifest. The lock still pins the *previous* revision,
        // and a regeneration always moves digests, so comparing against it
        // would refuse every publish after the first. The publish job
        // verifies the new manifest against the new lock from the public
        // side after uploading; nothing is lost, only reordered.
        println!(
            "test-corpus: candidate revision; the pinned lock describes the previous \
             publication and is deliberately not compared against"
        );
    } else if lock.is_unpublished() {
        // Nothing is published, so there is nothing whose signature could be
        // required; the flag becomes effective the moment a manifest is pinned.
        println!(
            "test-corpus: lock.json pins no published manifest yet{}",
            if require_signature {
                "; --require-signature applies once a manifest is pinned"
            } else {
                ""
            }
        );
    } else {
        if lock.manifest.blake3 != digest {
            problems.push(format!(
                "lock.json pins manifest {} but the tree recomputes {digest}; republish and re-pin, or restore the ledger",
                lock.manifest.blake3
            ));
        }
        if !offline {
            match published_manifest
                .ok_or_else(|| super::error("published manifest was not fetched"))
            {
                Err(err) => problems.push(format!("published manifest unavailable: {err}")),
                Ok(published) => {
                    let published_digest = blake3_bytes(&published);
                    if published_digest != lock.manifest.blake3 {
                        problems.push(format!(
                            "published manifest at {} hashes to {published_digest}, lock pins {}",
                            lock.manifest.url, lock.manifest.blake3
                        ));
                    } else if published != bytes {
                        problems.push("published manifest bytes differ from the recomputed manifest despite equal digest".to_owned());
                    } else {
                        println!("test-corpus: published manifest matches the lock and the tree");
                        let signature = verify_signature(&lock, &published);
                        match (signature, require_signature) {
                            (Ok(()), _) => println!(
                                "test-corpus: Sigstore bundle verified for {}",
                                lock.signature.certificate_identity
                            ),
                            (Err(err), true) => {
                                problems.push(format!("signature verification failed: {err}"))
                            }
                            (Err(err), false) => {
                                eprintln!("test-corpus: warning: signature not verified: {err}")
                            }
                        }
                    }
                }
            }
        } else if require_signature {
            problems.push("--require-signature cannot be satisfied with --offline".to_owned());
        }
    }
    if problems.is_empty() {
        println!(
            "test-corpus verify: ok ({} ledger entries)",
            inputs.ledger.files.len()
        );
        return Ok(());
    }
    problems.sort();
    problems.dedup();
    fail(format!(
        "test-corpus verify: {} problem(s)\n  {}",
        problems.len(),
        problems.join("\n  ")
    ))
}

/// Verify the pinned manifest's Sigstore bundle with cosign: exact workflow
/// identity, exact issuer. Requires cosign on PATH (or `RARPAR_COSIGN`).
fn verify_signature(lock: &Lock, manifest_bytes: &[u8]) -> Result<()> {
    if !sigstore::cosign_available() {
        return fail("cosign is not installed (install cosign, or set RARPAR_COSIGN)");
    }
    let bundle = http::get_to_vec(&lock.signature.bundle_url)?;
    let dir = PrivateDir::create(&std::env::temp_dir())?;
    let manifest_path = dir.write("manifest.json", manifest_bytes)?;
    let bundle_path = dir.write("manifest.json.sigstore.json", &bundle)?;
    sigstore::verify_blob(
        &manifest_path,
        &bundle_path,
        &lock.signature.certificate_identity,
        &lock.signature.certificate_oidc_issuer,
    )
}

/// A new directory only this user can enter, removed with its files on drop.
/// What `cosign` reads by name there is what this process wrote.
struct PrivateDir(PathBuf);

impl PrivateDir {
    /// Creates the directory under `parent`, under a name nothing holds.
    fn create(parent: &Path) -> Result<Self> {
        use std::hash::{BuildHasher, Hasher};
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for _ in 0..16 {
            // Each `RandomState` carries fresh random keys.
            let tag = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish();
            let path = parent.join(format!("rarpar-corpus-verify-{tag:016x}"));
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(source) => return Err(source.into()),
            }
        }
        fail("no free name for a temporary directory")
    }

    /// Writes a new file in the directory and returns its path.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let path = self.0.join(name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        std::io::Write::write_all(&mut file, bytes)?;
        Ok(path)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------- fetch ----

fn fetch(root: &Path, args: Vec<OsString>) -> Result<()> {
    let mut profiles: Vec<String> = Vec::new();
    let mut check_only = false;
    let mut parallel = 8usize;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--profile") => profiles.push(next_string(&mut iter, "--profile")?),
            Some("--check") => check_only = true,
            Some("--parallel") => {
                parallel = next_string(&mut iter, "--parallel")?
                    .parse()
                    .map_err(|_| super::error("--parallel must be a positive integer"))?;
                if parallel == 0 {
                    return fail("--parallel must be a positive integer");
                }
            }
            Some("-h" | "--help") => {
                print_usage();
                return Ok(());
            }
            _ => return fail(format!("unknown fetch option {arg:?}")),
        }
    }
    if profiles.is_empty() {
        return fail("fetch requires at least one --profile");
    }
    let lock = Lock::load(&repo_path(root, LOCK_FILE))?;
    if lock.is_unpublished() {
        return fail(format!(
            "{LOCK_FILE} pins no published manifest; publish a corpus and pin it before fetching (LFS hydration remains the transport until then)"
        ));
    }
    let manifest = locked_manifest(root, &lock)?;
    let wanted = manifest.select(&profiles)?;
    // Objects are content-addressed, so identical bytes under two paths are one
    // download: plan per digest, then place per path.
    let mut missing: Vec<&super::manifest::ManifestFile> = Vec::new();
    let mut present = 0usize;
    for file in &wanted {
        let destination = repo_path(root, &file.path);
        if destination.is_file() {
            let digest = digest_file(&destination)?;
            if !digest.lfs_pointer && digest.blake3 == file.blake3 && digest.size == file.size {
                present += 1;
                continue;
            }
        }
        missing.push(file);
    }
    let scratch = root.join("target").join("test-corpus").join("objects");
    let mut downloads: Vec<Download> = Vec::new();
    let mut by_digest: BTreeMap<String, PathBuf> = BTreeMap::new();
    for file in &missing {
        by_digest.entry(file.blake3.clone()).or_insert_with(|| {
            let temp = scratch.join(format!("{}.{}.part", file.blake3, std::process::id()));
            downloads.push(Download {
                url: lock.object_url(&file.blake3),
                destination: temp.clone(),
            });
            temp
        });
    }
    println!(
        "test-corpus fetch: profiles [{}] = {} files; {present} already present, {} to fetch ({} objects)",
        profiles.join(", "),
        wanted.len(),
        missing.len(),
        downloads.len()
    );
    if check_only {
        if missing.is_empty() {
            return Ok(());
        }
        let mut paths: Vec<&str> = missing.iter().map(|file| file.path.as_str()).collect();
        paths.sort();
        return fail(format!(
            "{} fixture(s) missing or stale:\n  {}",
            paths.len(),
            paths.join("\n  ")
        ));
    }
    if missing.is_empty() {
        return Ok(());
    }
    let transfers = http::get_many(&downloads, parallel)?;
    // Verify every downloaded object once, by digest.
    let mut verified: BTreeMap<&String, std::result::Result<(), String>> = BTreeMap::new();
    for (blake3, temp) in &by_digest {
        let url = lock.object_url(blake3);
        let status = transfers
            .iter()
            .find(|transfer| transfer.url == url)
            .map(|transfer| transfer.status);
        let outcome = (|| -> Result<()> {
            match status {
                Some(status) if (200..300).contains(&status) => {}
                Some(status) => return fail(format!("HTTP {status} for {url}")),
                None => return fail(format!("no transfer result for {url}")),
            }
            let digest = digest_file(temp)?;
            if digest.blake3 != *blake3 {
                return fail(format!(
                    "object {url} hashed to {} ({} bytes), manifest says {blake3}",
                    digest.blake3, digest.size
                ));
            }
            Ok(())
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(temp);
        }
        verified.insert(blake3, outcome.map_err(|err| err.to_string()));
    }
    // Place each path: the last path for a digest takes the temp file, the
    // others copy it, all through the atomic write path.
    let mut failures = Vec::new();
    let mut remaining: BTreeMap<&String, usize> = BTreeMap::new();
    for file in &missing {
        *remaining.entry(&file.blake3).or_default() += 1;
    }
    for file in &missing {
        let destination = repo_path(root, &file.path);
        let temp = &by_digest[&file.blake3];
        let outcome = match &verified[&file.blake3] {
            Err(err) => Err(err.clone()),
            Ok(()) => {
                let left = remaining.get_mut(&file.blake3).expect("counted");
                *left -= 1;
                let result = if *left == 0 {
                    match destination.parent() {
                        Some(parent) => fs::create_dir_all(parent).map_err(|err| err.to_string()),
                        None => Ok(()),
                    }
                    .and_then(|()| {
                        super::rename_into_place(temp, &destination).map_err(|err| err.to_string())
                    })
                } else {
                    fs::read(temp)
                        .map_err(|err| err.to_string())
                        .and_then(|bytes| {
                            write_atomic(&destination, &bytes).map_err(|err| err.to_string())
                        })
                };
                result.and_then(|()| {
                    // Size is checked on the placed file: the digest was
                    // checked on the object, and a copy is only a copy.
                    let placed = digest_file(&destination).map_err(|err| err.to_string())?;
                    if placed.blake3 != file.blake3 || placed.size != file.size {
                        return Err(format!(
                            "placed file hashes to {} ({} bytes), manifest says {} ({} bytes)",
                            placed.blake3, placed.size, file.blake3, file.size
                        ));
                    }
                    Ok(())
                })
            }
        };
        if let Err(err) = outcome {
            failures.push(format!("{}: {err}", file.path));
        }
    }
    for temp in by_digest.values() {
        let _ = fs::remove_file(temp);
    }
    if !failures.is_empty() {
        failures.sort();
        failures.dedup();
        return fail(format!(
            "test-corpus fetch: {} of {} fixture(s) failed; nothing partial was written\n  {}",
            failures.len(),
            missing.len(),
            failures.join("\n  ")
        ));
    }
    println!(
        "test-corpus fetch: {} fixture(s) hydrated and verified",
        missing.len()
    );
    Ok(())
}

/// The manifest the lock pins: from the local cache when its digest matches,
/// otherwise downloaded, digest-checked and cached.
fn locked_manifest(root: &Path, lock: &Lock) -> Result<Manifest> {
    let cache = root
        .join("target")
        .join("test-corpus")
        .join("manifests")
        .join(format!("{}.json", lock.manifest.blake3));
    if cache.is_file() {
        let bytes = fs::read(&cache)?;
        if blake3_bytes(&bytes) == lock.manifest.blake3 {
            return Manifest::parse(&bytes);
        }
        let _ = fs::remove_file(&cache);
    }
    let bytes = http::get_to_vec(&lock.manifest.url)?;
    let digest = blake3_bytes(&bytes);
    if digest != lock.manifest.blake3 {
        return fail(format!(
            "manifest at {} hashes to {digest}, lock pins {}",
            lock.manifest.url, lock.manifest.blake3
        ));
    }
    let manifest = Manifest::parse(&bytes)?;
    write_atomic(&cache, &bytes)?;
    Ok(manifest)
}

// -------------------------------------------------------------- publish ----

fn publish(root: &Path, args: Vec<OsString>) -> Result<()> {
    let mut dir: Option<PathBuf> = None;
    let mut base_url: Option<String> = None;
    let mut s3_endpoint: Option<String> = None;
    let mut bucket: Option<String> = None;
    let mut parallel = 4usize;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--dir") => dir = Some(next_path(&mut iter, "--dir")?),
            Some("--base-url") => base_url = Some(next_string(&mut iter, "--base-url")?),
            Some("--s3-endpoint") => s3_endpoint = Some(next_string(&mut iter, "--s3-endpoint")?),
            Some("--bucket") => bucket = Some(next_string(&mut iter, "--bucket")?),
            Some("--parallel") => {
                parallel = next_string(&mut iter, "--parallel")?
                    .parse()
                    .map_err(|_| super::error("--parallel must be a positive integer"))?;
            }
            Some("-h" | "--help") => {
                print_usage();
                return Ok(());
            }
            _ => return fail(format!("unknown publish option {arg:?}")),
        }
    }
    let dir = dir.ok_or_else(|| super::error("--dir is required"))?;
    let base_url = base_url.ok_or_else(|| super::error("--base-url is required"))?;
    let s3_endpoint = s3_endpoint.ok_or_else(|| super::error("--s3-endpoint is required"))?;
    let credentials = S3Credentials {
        access_key_id: std::env::var("R2_CORPUS_ACCESS_KEY_ID")
            .map_err(|_| super::error("R2_CORPUS_ACCESS_KEY_ID is not set"))?,
        secret_access_key: std::env::var("R2_CORPUS_SECRET_ACCESS_KEY")
            .map_err(|_| super::error("R2_CORPUS_SECRET_ACCESS_KEY is not set"))?,
    };
    if credentials.access_key_id.trim().is_empty()
        || credentials.secret_access_key.trim().is_empty()
    {
        return fail("R2 credentials are empty");
    }
    let publisher = Publisher {
        base_url: base_url.trim_end_matches('/').to_owned(),
        write_base: match bucket {
            Some(bucket) => format!("{}/{bucket}", s3_endpoint.trim_end_matches('/')),
            None => s3_endpoint.trim_end_matches('/').to_owned(),
        },
        credentials,
    };

    // What is being published, re-verified from the build directory rather
    // than trusted: manifest bytes hash to manifest.blake3, provenance names
    // that digest, and both bundles exist.
    let manifest_bytes = fs::read(dir.join("manifest.json"))?;
    let manifest_blake3 = fs::read_to_string(dir.join("manifest.blake3"))?
        .trim()
        .to_owned();
    if blake3_bytes(&manifest_bytes) != manifest_blake3 {
        return fail("manifest.json does not hash to manifest.blake3 in the build directory");
    }
    let manifest = Manifest::parse(&manifest_bytes)?;
    let provenance_bytes = fs::read(dir.join("provenance.json"))?;
    let provenance: Provenance = serde_json::from_slice(&provenance_bytes)?;
    if provenance.manifest_blake3 != manifest_blake3 {
        return fail("provenance.json names a different manifest digest");
    }
    let provenance_blake3 = blake3_bytes(&provenance_bytes);
    for bundle in [
        "manifest.json.sigstore.json",
        "provenance.json.sigstore.json",
    ] {
        if !dir.join(bundle).is_file() {
            return fail(format!(
                "{bundle} is missing from the build directory; sign before publishing"
            ));
        }
    }
    // The lock entry this publication will produce must be valid before a
    // single byte is uploaded: a build made outside the publish workflow (no
    // commit, no run) is not publishable.
    let lock = Lock::published(
        &publisher.base_url,
        &manifest_blake3,
        &provenance_blake3,
        &provenance.source.commit,
        &provenance.source.run_url,
    );
    lock.validate().map_err(|err| {
        super::error(format!(
            "refusing to publish a build that was not produced by the publish workflow: {err}"
        ))
    })?;
    // The tree must still hold exactly the bytes the manifest describes.
    let mut objects: Vec<(String, PathBuf, u64)> = Vec::new();
    for file in &manifest.files {
        let path = repo_path(root, &file.path);
        let digest =
            digest_file(&path).map_err(|err| super::error(format!("{}: {err}", file.path)))?;
        if digest.lfs_pointer || digest.blake3 != file.blake3 || digest.size != file.size {
            return fail(format!(
                "{}: tree bytes do not match the manifest; refusing to publish",
                file.path
            ));
        }
        objects.push((file.blake3.clone(), path, file.size));
    }
    // Content-addressed keys dedupe identical bytes.
    objects.sort();
    objects.dedup_by(|left, right| left.0 == right.0);
    println!(
        "test-corpus publish: {} objects ({} unique bytes) → {}",
        manifest.files.len(),
        objects.len(),
        publisher.write_base
    );

    let outcomes = publisher.put_all(&objects, parallel);
    let mut created = 0usize;
    let mut existed = 0usize;
    let mut failures = Vec::new();
    for outcome in outcomes {
        match outcome {
            Ok(PutOutcome::Created) => created += 1,
            Ok(PutOutcome::AlreadyPresent) => existed += 1,
            Err(err) => failures.push(err.to_string()),
        }
    }
    if !failures.is_empty() {
        failures.sort();
        return fail(format!(
            "object upload failed for {} object(s):\n  {}",
            failures.len(),
            failures.join("\n  ")
        ));
    }
    println!(
        "test-corpus publish: objects: {created} created, {existed} already present and verified"
    );

    // Manifest, provenance and their bundles last, so a manifest never points
    // at objects that are not there. The manifest is deterministic, but its
    // provenance and both bundles are not (timestamps, run ids, ephemeral
    // signing keys), so a manifest that is already published keeps its first
    // publication's provenance and signatures: this run is then an idempotent
    // re-verification, never a rewrite.
    let manifest_key = format!("{MANIFESTS_PREFIX}{manifest_blake3}.json");
    let provenance_key = format!("{MANIFESTS_PREFIX}{manifest_blake3}.provenance.json");
    let lock = match publisher.already_published(&manifest_key, &manifest_bytes)? {
        Some(()) => {
            let existing = http::get_to_vec(&publisher.fresh_public_url(&provenance_key))?;
            let existing_provenance: Provenance =
                serde_json::from_slice(&existing).map_err(|err| {
                    super::error(format!("published provenance is unreadable: {err}"))
                })?;
            if existing_provenance.manifest_blake3 != manifest_blake3 {
                return fail(format!(
                    "published provenance at {provenance_key} names manifest {}, not {manifest_blake3}; failing closed",
                    existing_provenance.manifest_blake3
                ));
            }
            for bundle in [
                format!("{manifest_key}.sigstore.json"),
                format!("{provenance_key}.sigstore.json"),
            ] {
                http::get_to_vec(&publisher.fresh_public_url(&bundle)).map_err(|err| {
                    super::error(format!("published bundle {bundle} is missing: {err}"))
                })?;
            }
            println!(
                "test-corpus publish: manifest {manifest_blake3} was already published by {}; keeping its provenance and signatures",
                existing_provenance.source.run_url
            );
            Lock::published(
                &publisher.base_url,
                &manifest_blake3,
                &blake3_bytes(&existing),
                &existing_provenance.source.commit,
                &existing_provenance.source.run_url,
            )
        }
        None => {
            publisher.put_document(
                &dir.join("manifest.json"),
                &manifest_key,
                "application/json",
                Some(&manifest_blake3),
            )?;
            publisher.put_document(
                &dir.join("manifest.json.sigstore.json"),
                &format!("{manifest_key}.sigstore.json"),
                "application/json",
                None,
            )?;
            publisher.put_document(
                &dir.join("provenance.json"),
                &provenance_key,
                "application/json",
                Some(&provenance_blake3),
            )?;
            publisher.put_document(
                &dir.join("provenance.json.sigstore.json"),
                &format!("{provenance_key}.sigstore.json"),
                "application/json",
                None,
            )?;
            lock
        }
    };
    lock.validate()?;

    let rendered = lock.render()?;
    write_atomic(&dir.join("lock.json"), rendered.as_bytes())?;
    println!(
        "test-corpus publish: done. Pin this in {LOCK_FILE} through a reviewed PR:\n{rendered}"
    );
    Ok(())
}

enum PutOutcome {
    Created,
    AlreadyPresent,
}

struct Publisher {
    base_url: String,
    write_base: String,
    credentials: S3Credentials,
}

/// A counter that makes every read-back URL in this process distinct, so two
/// objects (or a retry of one) can never share a cache key.
fn read_back_sequence() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl Publisher {
    fn public_url(&self, key: &str) -> String {
        format!("{}/{key}", self.base_url)
    }

    /// The public URL with a token no cache has answered before.
    ///
    /// A read-back reads this process's own write, through whatever sits in
    /// front of the bucket. If that URL was requested while the object was
    /// still absent — a probe, an earlier attempt, a consumer that was too
    /// early — the "absent" can itself be cached, and the read-back would be
    /// served it and conclude the upload never landed. A cache key covers the
    /// query string, so an unseen token cannot have a stored answer, while
    /// object storage ignores a query it was not asked about.
    fn fresh_public_url(&self, key: &str) -> String {
        format!(
            "{}?rarpar-read-back={}-{}",
            self.public_url(key),
            std::process::id(),
            read_back_sequence()
        )
    }

    fn write_url(&self, key: &str) -> String {
        format!("{}/{key}", self.write_base)
    }

    /// Conditional PUT of one object; on 412 the public copy is read back and
    /// must hash to the same digest, otherwise this is an error, never a
    /// replacement.
    fn put_object(&self, blake3: &str, path: &Path, size: u64) -> Result<PutOutcome> {
        let key = format!("{OBJECTS_PREFIX}{blake3}");
        match http::put_conditional(
            path,
            &self.write_url(&key),
            "application/octet-stream",
            &self.credentials,
        )? {
            status if (200..300).contains(&status) => {
                self.read_back(&key, blake3, size)?;
                Ok(PutOutcome::Created)
            }
            412 => {
                self.read_back(&key, blake3, size)?;
                Ok(PutOutcome::AlreadyPresent)
            }
            status => fail(format!("PUT {key}: HTTP {status}")),
        }
    }

    fn read_back(&self, key: &str, blake3: &str, size: u64) -> Result<()> {
        let temp = std::env::temp_dir().join(format!(
            "rarpar-corpus-readback-{}-{blake3}",
            std::process::id()
        ));
        http::get_to_file(&self.fresh_public_url(key), &temp)?;
        let digest = digest_file(&temp);
        let _ = fs::remove_file(&temp);
        let digest = digest?;
        if digest.blake3 != blake3 || digest.size != size {
            return fail(format!(
                "read-back of {key} hashed to {} ({} bytes), expected {blake3} ({size} bytes): the stored object is not the one being published; failing closed",
                digest.blake3, digest.size
            ));
        }
        Ok(())
    }

    /// Whether the manifest is already on the public side with exactly these
    /// bytes. A manifest that exists with *different* bytes under the same
    /// digest key is a corrupted mirror and fails closed.
    fn already_published(&self, key: &str, bytes: &[u8]) -> Result<Option<()>> {
        let temp = std::env::temp_dir().join(format!(
            "rarpar-corpus-published-{}-{}",
            std::process::id(),
            blake3_bytes(key.as_bytes())
        ));
        match http::get_to_file(&self.fresh_public_url(key), &temp) {
            Err(_) => Ok(None),
            Ok(()) => {
                let existing = fs::read(&temp)?;
                let _ = fs::remove_file(&temp);
                if existing == bytes {
                    Ok(Some(()))
                } else {
                    fail(format!(
                        "{key} is already published with different bytes (blake3 {}); failing closed",
                        blake3_bytes(&existing)
                    ))
                }
            }
        }
    }

    fn put_document(
        &self,
        path: &Path,
        key: &str,
        content_type: &str,
        expected_blake3: Option<&str>,
    ) -> Result<()> {
        let bytes = fs::read(path)?;
        let digest = blake3_bytes(&bytes);
        if let Some(expected) = expected_blake3
            && digest != expected
        {
            return fail(format!("{} does not hash to {expected}", path.display()));
        }
        match http::put_conditional(path, &self.write_url(key), content_type, &self.credentials)? {
            status if (200..300).contains(&status) => {}
            412 => {}
            status => return fail(format!("PUT {key}: HTTP {status}")),
        }
        let stored = http::get_to_vec(&self.fresh_public_url(key))?;
        if stored != bytes {
            return fail(format!(
                "read-back of {key} differs from the bytes being published; failing closed"
            ));
        }
        println!(
            "test-corpus publish: {key} ({} bytes) verified",
            bytes.len()
        );
        Ok(())
    }

    fn put_all(
        &self,
        objects: &[(String, PathBuf, u64)],
        parallel: usize,
    ) -> Vec<Result<PutOutcome>> {
        let parallel = parallel.clamp(1, 8);
        // Errors cross threads as strings: the boxed error type is not Send.
        let mut results: Vec<Option<std::result::Result<PutOutcome, String>>> =
            (0..objects.len()).map(|_| None).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let slots = std::sync::Mutex::new(&mut results);
        std::thread::scope(|scope| {
            for _ in 0..parallel {
                scope.spawn(|| {
                    loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if index >= objects.len() {
                            return;
                        }
                        let (blake3, path, size) = &objects[index];
                        let outcome = self
                            .put_object(blake3, path, *size)
                            .map_err(|err| format!("{blake3} ({}): {err}", path.display()));
                        slots.lock().expect("publish result lock")[index] = Some(outcome);
                    }
                });
            }
        });
        results
            .into_iter()
            .map(|slot| match slot {
                Some(Ok(outcome)) => Ok(outcome),
                Some(Err(message)) => fail(message),
                None => fail("object was never attempted"),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_corpus::blake3_bytes;
    use crate::test_corpus::http::ALLOW_PLAIN_HTTP_ENV;
    use crate::test_corpus::http::tests::{ENV_LOCK, FakeServer};

    #[test]
    fn a_private_directory_is_new_private_and_removed() {
        let parent = std::env::temp_dir();
        let first = PrivateDir::create(&parent).unwrap();
        let second = PrivateDir::create(&parent).unwrap();
        assert_ne!(first.0, second.0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&first.0).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let file = first.write("blob", b"bytes").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"bytes");
        assert!(first.write("blob", b"again").is_err());
        let path = first.0.clone();
        drop(first);
        assert!(!path.exists());
        assert!(second.0.is_dir());
    }

    /// A miniature repository: a ledger with three fixtures (two of them
    /// byte-identical), the checked-in toolchain lock, one profile per file
    /// group, and no fixture bytes on disk yet.
    fn scaffold(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("xtask-corpus-e2e-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("test-corpus")).unwrap();
        fs::create_dir_all(root.join("bench/rarpar-bench/config")).unwrap();
        fs::copy(
            crate::workspace_root().join(TOOLCHAINS_FILE),
            root.join(TOOLCHAINS_FILE),
        )
        .unwrap();
        fs::create_dir_all(root.join("gen")).unwrap();
        fs::write(root.join("gen/gen.sh"), "#!/bin/sh\n").unwrap();
        let alpha = blake3_bytes(b"alpha-bytes");
        let beta = blake3_bytes(b"beta-bytes");
        let ledger = format!(
            r#"{{"schema_version":1,"toolchains":"{TOOLCHAINS_FILE}",
                "generators":{{"gen.sh":{{"path":"gen/gen.sh","toolchains":["rarlab-7.20"],"byte_reproducible":false}}}},
                "upstreams":{{}},
                "files":[
                 {{"path":"crates/unrar-rs/tests/fixtures/rar5/a.rar","size":11,"blake3":"{alpha}","format":"rar5","source":{{"kind":"generated","generator":"gen.sh","toolchains":["rarlab-7.20"]}}}},
                 {{"path":"crates/unrar-rs/tests/fixtures/rar5/a-twin.rar","size":11,"blake3":"{alpha}","format":"rar5","source":{{"kind":"generated","generator":"gen.sh","toolchains":["rarlab-7.20"]}}}},
                 {{"path":"crates/par2-rs/tests/fixtures/b.par2","size":10,"blake3":"{beta}","format":"par2","source":{{"kind":"generated","generator":"gen.sh","toolchains":["rarlab-7.20"]}}}}
                ]}}"#
        );
        fs::write(root.join(LEDGER_FILE), ledger).unwrap();
        fs::write(
            root.join(PROFILES_FILE),
            r#"{"schema_version":1,"profiles":{
                "unrar":{"include":["crates/unrar-rs/tests/fixtures/**"]},
                "par2":{"include":["crates/par2-rs/tests/fixtures/**"]}}}"#,
        )
        .unwrap();
        root
    }

    fn manifest_for(root: &Path) -> (Vec<u8>, String) {
        let (lock, lock_blake3) = ToolchainLock::load(&repo_path(root, TOOLCHAINS_FILE)).unwrap();
        let ledger = Ledger::load(&repo_path(root, LEDGER_FILE)).unwrap();
        let profiles = ProfilesFile::load(&repo_path(root, PROFILES_FILE)).unwrap();
        let manifest = Manifest::build(&ledger, &profiles, &lock, &lock_blake3).unwrap();
        let bytes = manifest.canonical_bytes().unwrap();
        let digest = blake3_bytes(&bytes);
        (bytes, digest)
    }

    fn arguments(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    /// `--candidate` is what the publish workflow's assemble job runs: the
    /// gathered tree is the next revision, so it is held to the ledger with no
    /// pending grace, while the lock — which pins the previous revision, whose
    /// digests a regeneration always moves — is deliberately not compared
    /// against. Without this mode every publish after the first fails in
    /// assemble.
    #[test]
    fn candidate_verify_holds_the_tree_but_not_the_previous_lock() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = scaffold("candidate");
        for (path, bytes) in [
            (
                "crates/unrar-rs/tests/fixtures/rar5/a.rar",
                &b"alpha-bytes"[..],
            ),
            (
                "crates/unrar-rs/tests/fixtures/rar5/a-twin.rar",
                &b"alpha-bytes"[..],
            ),
            ("crates/par2-rs/tests/fixtures/b.par2", &b"beta-bytes"[..]),
        ] {
            write_atomic(&repo_path(&root, path), bytes).unwrap();
        }
        // A pinned lock naming a manifest this tree does not recompute — the
        // previous revision, as far as this test is concerned.
        let lock = Lock::published(
            "http://127.0.0.1:1",
            &"0".repeat(64),
            &"0".repeat(64),
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/scryer-media/rarpar/actions/runs/1",
        );
        fs::write(root.join(LOCK_FILE), lock.render().unwrap()).unwrap();

        // The strict comparison refuses the mismatch; candidate does not
        // compare at all and passes on the same tree.
        let err = verify(&root, arguments(&["--offline", "--all-present"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("republish and re-pin"), "{err}");
        verify(&root, arguments(&["--candidate", "--all-present"])).unwrap();

        // No pending grace for a candidate: its tree must be exactly its
        // ledger, because this tree is what the revision will BE.
        fs::remove_file(repo_path(&root, "crates/par2-rs/tests/fixtures/b.par2")).unwrap();
        let err = verify(&root, arguments(&["--candidate", "--all-present"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing from the tree"), "{err}");

        // A candidate has no published signature to require.
        let err = verify(&root, arguments(&["--candidate", "--require-signature"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not published yet"), "{err}");
        let _ = fs::remove_dir_all(root);
    }

    /// A ledger path the pinned manifest does not carry is *pending first
    /// publication*: it can be hydrated from nowhere and its recorded digest
    /// is a placeholder until the publish run refreshes it, so verify exempts
    /// it — while everything already published is still held to the pinned
    /// manifest, byte for byte. This is what lets a fixture-adding PR go
    /// green before the revision that carries the fixture exists.
    #[test]
    fn a_ledger_path_pending_first_publication_is_tolerated_until_published() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = scaffold("pending");
        for (path, bytes) in [
            (
                "crates/unrar-rs/tests/fixtures/rar5/a.rar",
                &b"alpha-bytes"[..],
            ),
            (
                "crates/unrar-rs/tests/fixtures/rar5/a-twin.rar",
                &b"alpha-bytes"[..],
            ),
            ("crates/par2-rs/tests/fixtures/b.par2", &b"beta-bytes"[..]),
        ] {
            write_atomic(&repo_path(&root, path), bytes).unwrap();
        }
        // The published manifest is the ledger as it stood BEFORE the new
        // entry: exactly what a pinned revision knows.
        let (manifest_bytes, manifest_blake3) = manifest_for(&root);
        let manifest_key = format!("/{MANIFESTS_PREFIX}{manifest_blake3}.json");
        let routes: Vec<crate::test_corpus::http::tests::Route> = vec![(
            ("GET", Box::leak(manifest_key.into_boxed_str())),
            (200, manifest_bytes.clone()),
        )];
        let server = FakeServer::start(routes);
        unsafe { std::env::set_var(ALLOW_PLAIN_HTTP_ENV, "1") };
        let lock = Lock::published(
            &server.base_url,
            &manifest_blake3,
            &blake3_bytes(b"provenance"),
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/scryer-media/rarpar/actions/runs/1",
        );
        fs::write(root.join(LOCK_FILE), lock.render().unwrap()).unwrap();

        // Now the ledger gains a path the pinned manifest cannot know, with
        // the placeholder digest a hand-written entry carries.
        let ledger_text = fs::read_to_string(root.join(LEDGER_FILE)).unwrap();
        let with_pending = ledger_text.replace(
            r#"{"path":"crates/unrar-rs/tests/fixtures/rar5/a.rar""#,
            &format!(
                r#"{{"path":"crates/unrar-rs/tests/fixtures/rar5/PENDING.rar","size":0,"blake3":"{}","format":"rar5","source":{{"kind":"generated","generator":"gen.sh","toolchains":["rarlab-7.20"]}}}},
                 {{"path":"crates/unrar-rs/tests/fixtures/rar5/a.rar""#,
                "0".repeat(64)
            ),
        );
        assert_ne!(with_pending, ledger_text);
        fs::write(root.join(LEDGER_FILE), with_pending).unwrap();

        // Absent: exempt. The published subset still matches the pinned
        // manifest byte for byte, so verify passes.
        verify(&root, arguments(&["--all-present"])).unwrap();

        // Present with arbitrary bytes (a developer generated locally): the
        // placeholder digest is not compared — the publish refresh is the
        // authority — so verify still passes.
        write_atomic(
            &repo_path(&root, "crates/unrar-rs/tests/fixtures/rar5/PENDING.rar"),
            b"locally-generated",
        )
        .unwrap();
        verify(&root, arguments(&["--all-present"])).unwrap();

        // The grace is the pending path's alone: a *published* path that goes
        // missing still fails --all-present.
        fs::remove_file(repo_path(
            &root,
            "crates/unrar-rs/tests/fixtures/rar5/a.rar",
        ))
        .unwrap();
        let err = verify(&root, arguments(&["--all-present"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing from the tree"), "{err}");
        unsafe { std::env::remove_var(ALLOW_PLAIN_HTTP_ENV) };
        let _ = fs::remove_dir_all(root);
    }

    /// The same window exists for what *writes* and *selects* a pending
    /// fixture: the generator, the profile, the include pattern and the
    /// toolchain lock entry a fixture-adding PR introduces cannot be in the
    /// pinned manifest either. They are pending on the one condition that
    /// nothing already published depends on them.
    #[test]
    fn a_generator_profile_and_toolchain_pending_first_publication_are_tolerated() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = scaffold("pending-tables");
        for (path, bytes) in [
            (
                "crates/unrar-rs/tests/fixtures/rar5/a.rar",
                &b"alpha-bytes"[..],
            ),
            (
                "crates/unrar-rs/tests/fixtures/rar5/a-twin.rar",
                &b"alpha-bytes"[..],
            ),
            ("crates/par2-rs/tests/fixtures/b.par2", &b"beta-bytes"[..]),
        ] {
            write_atomic(&repo_path(&root, path), bytes).unwrap();
        }
        // The published manifest is an older revision's: from before the lock
        // carried a PAR3 generator, and with the lock digest of that time.
        let (lock, _) = ToolchainLock::load(&repo_path(&root, TOOLCHAINS_FILE)).unwrap();
        let par3 = lock.par3_generator.id.clone();
        let (current_bytes, _) = manifest_for(&root);
        let mut published = Manifest::parse(&current_bytes).unwrap();
        assert!(published.toolchains.par3_generator.is_some());
        published.toolchains.par3_generator = None;
        published.toolchains.lock_blake3 = blake3_bytes(b"the lock as it was");
        let manifest_bytes = published.canonical_bytes().unwrap();
        let manifest_blake3 = blake3_bytes(&manifest_bytes);
        let manifest_key = format!("/{MANIFESTS_PREFIX}{manifest_blake3}.json");
        let routes: Vec<crate::test_corpus::http::tests::Route> = vec![(
            ("GET", Box::leak(manifest_key.into_boxed_str())),
            (200, manifest_bytes.clone()),
        )];
        let server = FakeServer::start(routes);
        unsafe { std::env::set_var(ALLOW_PLAIN_HTTP_ENV, "1") };
        let lock = Lock::published(
            &server.base_url,
            &manifest_blake3,
            &blake3_bytes(b"provenance"),
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/scryer-media/rarpar/actions/runs/1",
        );
        fs::write(root.join(LOCK_FILE), lock.render().unwrap()).unwrap();

        // The ledger gains a generator on the PAR3 toolchain and a path it
        // writes; the profiles gain one that selects it, and the published
        // `par2` profile gains an include pattern reaching the same root.
        let ledger_text = fs::read_to_string(root.join(LEDGER_FILE)).unwrap();
        let with_pending = ledger_text
            .replace(
                r#""generators":{"gen.sh":"#,
                &format!(
                    r#""generators":{{"par3.sh":{{"path":"gen/gen.sh","toolchains":["{par3}"],"byte_reproducible":false}},"gen.sh":"#
                ),
            )
            .replace(
                r#"{"path":"crates/unrar-rs/tests/fixtures/rar5/a.rar""#,
                &format!(
                    r#"{{"path":"crates/par3-rs/tests/fixtures/PENDING.par3","size":0,"blake3":"{}","format":"par3","source":{{"kind":"generated","generator":"par3.sh","toolchains":["{par3}"]}}}},
                 {{"path":"crates/unrar-rs/tests/fixtures/rar5/a.rar""#,
                    "0".repeat(64)
                ),
            );
        assert_ne!(with_pending, ledger_text);
        fs::write(root.join(LEDGER_FILE), &with_pending).unwrap();
        fs::write(
            root.join(PROFILES_FILE),
            r#"{"schema_version":1,"profiles":{
                "unrar":{"include":["crates/unrar-rs/tests/fixtures/**"]},
                "par2":{"include":["crates/par2-rs/tests/fixtures/**","crates/par3-rs/tests/fixtures/**"]},
                "par3":{"include":["crates/par3-rs/tests/fixtures/**"]}}}"#,
        )
        .unwrap();
        verify(&root, arguments(&["--all-present"])).unwrap();

        // A published path re-attributed to the pending generator and
        // toolchain is not a fixture in flight: it fails.
        let reattributed = {
            let marker = r#"{"path":"crates/par2-rs/tests/fixtures/b.par2""#;
            let at = with_pending.find(marker).unwrap();
            let tail = &with_pending[at..];
            let fixed = tail.replacen(
                r#""generator":"gen.sh","toolchains":["rarlab-7.20"]"#,
                &format!(r#""generator":"par3.sh","toolchains":["{par3}"]"#),
                1,
            );
            assert_ne!(fixed, tail);
            format!("{}{fixed}", &with_pending[..at])
        };
        fs::write(root.join(LEDGER_FILE), reattributed).unwrap();
        let err = verify(&root, arguments(&["--all-present"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("pinned manifest does not carry"), "{err}");
        fs::write(root.join(LEDGER_FILE), &with_pending).unwrap();

        // Nor is a pending profile that selects a published path.
        fs::write(
            root.join(PROFILES_FILE),
            r#"{"schema_version":1,"profiles":{
                "unrar":{"include":["crates/unrar-rs/tests/fixtures/**"]},
                "par2":{"include":["crates/par2-rs/tests/fixtures/**"]},
                "par3":{"include":["crates/par3-rs/tests/fixtures/**","crates/par2-rs/tests/fixtures/**"]}}}"#,
        )
        .unwrap();
        let err = verify(&root, arguments(&["--all-present"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("yet selects"), "{err}");
        unsafe { std::env::remove_var(ALLOW_PLAIN_HTTP_ENV) };
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn fetch_hydrates_verifies_dedupes_and_fails_closed() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = scaffold("fetch");
        let (manifest_bytes, manifest_blake3) = manifest_for(&root);
        let alpha = blake3_bytes(b"alpha-bytes");
        let beta = blake3_bytes(b"beta-bytes");
        let manifest_key = format!("/{MANIFESTS_PREFIX}{manifest_blake3}.json");
        let alpha_key = format!("/{OBJECTS_PREFIX}{alpha}");
        let beta_key = format!("/{OBJECTS_PREFIX}{beta}");
        // beta is served corrupted: the fetch must refuse it and still place alpha.
        let routes: Vec<crate::test_corpus::http::tests::Route> = vec![
            (
                ("GET", Box::leak(manifest_key.into_boxed_str())),
                (200, manifest_bytes.clone()),
            ),
            (
                ("GET", Box::leak(alpha_key.into_boxed_str())),
                (200, b"alpha-bytes".to_vec()),
            ),
            (
                ("GET", Box::leak(beta_key.into_boxed_str())),
                (200, b"beta-BROKEN".to_vec()),
            ),
        ];
        let server = FakeServer::start(routes);
        unsafe { std::env::set_var(ALLOW_PLAIN_HTTP_ENV, "1") };
        let lock = Lock::published(
            &server.base_url,
            &manifest_blake3,
            &blake3_bytes(b"provenance"),
            "0123456789abcdef0123456789abcdef01234567",
            "https://github.com/scryer-media/rarpar/actions/runs/1",
        );
        fs::write(root.join(LOCK_FILE), lock.render().unwrap()).unwrap();

        // The unrar profile: two paths, one object.
        fetch(&root, vec!["--profile".into(), "unrar".into()]).unwrap();
        assert_eq!(
            fs::read(root.join("crates/unrar-rs/tests/fixtures/rar5/a.rar")).unwrap(),
            b"alpha-bytes"
        );
        assert_eq!(
            fs::read(root.join("crates/unrar-rs/tests/fixtures/rar5/a-twin.rar")).unwrap(),
            b"alpha-bytes"
        );
        let alpha_gets = server
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, p, _)| m == "GET" && p.ends_with(&alpha))
            .count();
        assert_eq!(alpha_gets, 1, "identical bytes are fetched once");
        // A second fetch finds everything present and downloads nothing.
        let before = server.requests.lock().unwrap().len();
        fetch(&root, vec!["--profile".into(), "unrar".into()]).unwrap();
        assert_eq!(
            server.requests.lock().unwrap().len(),
            before,
            "present fixtures are not re-fetched"
        );
        // --check on the missing profile fails without writing.
        assert!(
            fetch(
                &root,
                vec!["--profile".into(), "par2".into(), "--check".into()]
            )
            .is_err()
        );
        // The corrupted object fails closed: error, and no file placed.
        let err = fetch(&root, vec!["--profile".into(), "par2".into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("hashed to"), "{err}");
        assert!(!root.join("crates/par2-rs/tests/fixtures/b.par2").exists());
        assert!(
            !root.join("crates/par2-rs/tests/fixtures").exists()
                || fs::read_dir(root.join("crates/par2-rs/tests/fixtures"))
                    .unwrap()
                    .count()
                    == 0,
            "no partial file"
        );
        // hydrate on a published lock is fetch.
        hydrate(&root, vec!["--profile".into(), "unrar".into()]).unwrap();
        // A tampered manifest (digest mismatch) is refused before anything is read.
        let mut tampered = lock.clone();
        tampered.manifest.blake3 = blake3_bytes(b"other").clone();
        tampered.manifest.url = tampered.manifest_url();
        tampered.signature.bundle_url = format!("{}.sigstore.json", tampered.manifest_url());
        tampered.provenance.url = tampered.provenance_url();
        fs::write(root.join(LOCK_FILE), tampered.render().unwrap()).unwrap();
        fs::remove_file(root.join("crates/unrar-rs/tests/fixtures/rar5/a.rar")).unwrap();
        assert!(fetch(&root, vec!["--profile".into(), "unrar".into()]).is_err());
        assert!(
            !root
                .join("crates/unrar-rs/tests/fixtures/rar5/a.rar")
                .exists()
        );
        unsafe { std::env::remove_var(ALLOW_PLAIN_HTTP_ENV) };
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn build_writes_a_manifest_that_verify_recomputes_and_publish_rechecks() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = scaffold("build");
        // Put the bytes in place so build can check the tree.
        for (path, bytes) in [
            (
                "crates/unrar-rs/tests/fixtures/rar5/a.rar",
                &b"alpha-bytes"[..],
            ),
            (
                "crates/unrar-rs/tests/fixtures/rar5/a-twin.rar",
                &b"alpha-bytes"[..],
            ),
            ("crates/par2-rs/tests/fixtures/b.par2", &b"beta-bytes"[..]),
        ] {
            write_atomic(&repo_path(&root, path), bytes).unwrap();
        }
        let out = root.join("out");
        build(&root, vec!["--out".into(), out.clone().into()]).unwrap();
        let (bytes, digest) = manifest_for(&root);
        assert_eq!(fs::read(out.join("manifest.json")).unwrap(), bytes);
        assert_eq!(
            fs::read_to_string(out.join("manifest.blake3"))
                .unwrap()
                .trim(),
            digest
        );
        let objects = fs::read_to_string(out.join("objects.tsv")).unwrap();
        assert_eq!(objects.lines().count(), 3);
        let provenance: Provenance =
            serde_json::from_slice(&fs::read(out.join("provenance.json")).unwrap()).unwrap();
        assert_eq!(provenance.manifest_blake3, digest);
        // Corrupt one fixture: build refuses (tree disagrees with ledger).
        fs::write(
            repo_path(&root, "crates/par2-rs/tests/fixtures/b.par2"),
            b"changed",
        )
        .unwrap();
        let err = build(&root, vec!["--out".into(), out.clone().into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("tree disagrees with the ledger"), "{err}");
        // A blocked entry stops the build even with a consistent tree.
        fs::write(
            repo_path(&root, "crates/par2-rs/tests/fixtures/b.par2"),
            b"beta-bytes",
        )
        .unwrap();
        let ledger_text = fs::read_to_string(root.join(LEDGER_FILE)).unwrap();
        let blocked = ledger_text.replace(
            r#""source":{"kind":"generated","generator":"gen.sh","toolchains":["rarlab-7.20"]}}
                ]"#,
            r#""source":{"kind":"blocked","reason":"who wrote this?"}}
                ]"#,
        );
        assert_ne!(blocked, ledger_text);
        fs::write(root.join(LEDGER_FILE), blocked).unwrap();
        let err = build(&root, vec!["--out".into(), out.clone().into()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("blocked on incomplete provenance"), "{err}");
        // publish refuses a build directory without signatures.
        fs::write(root.join(LEDGER_FILE), ledger_text).unwrap();
        build(&root, vec!["--out".into(), out.clone().into()]).unwrap();
        unsafe {
            std::env::set_var("R2_CORPUS_ACCESS_KEY_ID", "k");
            std::env::set_var("R2_CORPUS_SECRET_ACCESS_KEY", "s");
        }
        let err = publish(
            &root,
            vec![
                "--dir".into(),
                out.clone().into(),
                "--base-url".into(),
                "https://corpus.example.net".into(),
                "--s3-endpoint".into(),
                "https://acct.r2.cloudflarestorage.com".into(),
                "--bucket".into(),
                "corpus".into(),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("sigstore.json is missing"), "{err}");
        unsafe {
            std::env::remove_var("R2_CORPUS_ACCESS_KEY_ID");
            std::env::remove_var("R2_CORPUS_SECRET_ACCESS_KEY");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// publish: conditional PUTs for every unique object and document, each
    /// read back from the public side; a read-back that disagrees fails closed.
    #[test]
    fn publish_uploads_conditionally_and_reads_everything_back() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = scaffold("publish");
        // A publishable build carries the workflow's identity in its provenance.
        unsafe {
            std::env::set_var("GITHUB_SERVER_URL", "https://github.com");
            std::env::set_var("GITHUB_REPOSITORY", "scryer-media/rarpar");
            std::env::set_var("GITHUB_SHA", "0123456789abcdef0123456789abcdef01234567");
            std::env::set_var("GITHUB_RUN_ID", "42");
        }
        for (path, bytes) in [
            (
                "crates/unrar-rs/tests/fixtures/rar5/a.rar",
                &b"alpha-bytes"[..],
            ),
            (
                "crates/unrar-rs/tests/fixtures/rar5/a-twin.rar",
                &b"alpha-bytes"[..],
            ),
            ("crates/par2-rs/tests/fixtures/b.par2", &b"beta-bytes"[..]),
        ] {
            write_atomic(&repo_path(&root, path), bytes).unwrap();
        }
        let out = root.join("out");
        build(&root, vec!["--out".into(), out.clone().into()]).unwrap();
        for bundle in [
            "manifest.json.sigstore.json",
            "provenance.json.sigstore.json",
        ] {
            fs::write(out.join(bundle), format!("{{\"fake\":\"{bundle}\"}}")).unwrap();
        }
        let manifest_blake3 = fs::read_to_string(out.join("manifest.blake3"))
            .unwrap()
            .trim()
            .to_owned();
        let alpha = blake3_bytes(b"alpha-bytes");
        let beta = blake3_bytes(b"beta-bytes");
        let leak = |text: String| -> &'static str { Box::leak(text.into_boxed_str()) };
        // alpha already exists on the bucket (412) and reads back identical;
        // beta and every document are new: their PUTs land in the store and the
        // read-backs are answered from it.
        let routes: Vec<crate::test_corpus::http::tests::Route> = vec![
            (
                ("PUT", leak(format!("/bucket/{OBJECTS_PREFIX}{alpha}"))),
                (412, Vec::new()),
            ),
            (
                ("GET", leak(format!("/{OBJECTS_PREFIX}{alpha}"))),
                (200, b"alpha-bytes".to_vec()),
            ),
        ];
        let server = FakeServer::start_stateful(routes, "/bucket");
        // The edge already answered "absent" for every key before this run
        // stored anything — a probe, an earlier attempt, a consumer that was
        // too early. A publication reads its own writes, so every read it
        // makes has to reach the bucket rather than that cached miss. This is
        // the failure a real publish hit: the object was stored, and the bare
        // URL kept serving 404 (`cf-cache-status: HIT`) for hours.
        server.cache_every_absence();
        unsafe {
            std::env::set_var(ALLOW_PLAIN_HTTP_ENV, "1");
            std::env::set_var("R2_CORPUS_ACCESS_KEY_ID", "AKIDTEST");
            std::env::set_var("R2_CORPUS_SECRET_ACCESS_KEY", "verysecret");
        }
        let args = |base: &str| -> Vec<OsString> {
            vec![
                "--dir".into(),
                out.clone().into(),
                "--base-url".into(),
                base.into(),
                "--s3-endpoint".into(),
                base.into(),
                "--bucket".into(),
                "bucket".into(),
                "--parallel".into(),
                "1".into(),
            ]
        };
        publish(&root, args(&server.base_url)).unwrap();
        let lock = Lock::load(&out.join("lock.json")).unwrap();
        assert_eq!(lock.manifest.blake3, manifest_blake3);
        assert_eq!(lock.base_url, server.base_url);
        {
            let requests = server.requests.lock().unwrap();
            let puts: Vec<&str> = requests
                .iter()
                .filter(|(m, _, _)| m == "PUT")
                .map(|(_, p, _)| p.as_str())
                .collect();
            assert_eq!(puts.len(), 6, "two objects + four documents: {puts:?}");
            assert!(
                puts.iter().all(|p| p.starts_with("/bucket/")),
                "writes go to the S3 endpoint: {puts:?}"
            );
            for (_, _, headers) in requests.iter().filter(|(m, _, _)| m == "PUT") {
                let joined = headers.join("\n").to_ascii_lowercase();
                assert!(joined.contains("if-none-match: *"), "{joined}");
                assert!(
                    joined.contains("authorization: aws4-hmac-sha256"),
                    "{joined}"
                );
                assert!(!joined.contains("verysecret"));
            }
            // Manifest is written after every object.
            let order: Vec<&str> = puts.clone();
            let last_object = order.iter().rposition(|p| p.contains("/objects/")).unwrap();
            let first_manifest = order
                .iter()
                .position(|p| p.contains("/manifests/"))
                .unwrap();
            assert!(last_object < first_manifest, "{order:?}");
        }
        // Publishing the same manifest again is idempotent: objects are
        // re-verified, but the first publication's provenance and signatures
        // stay, and no manifest-side PUT is attempted.
        let before = server.requests.lock().unwrap().len();
        publish(&root, args(&server.base_url)).unwrap();
        {
            let requests = server.requests.lock().unwrap();
            let new_puts: Vec<&str> = requests[before..]
                .iter()
                .filter(|(m, _, _)| m == "PUT")
                .map(|(_, p, _)| p.as_str())
                .collect();
            assert!(
                new_puts.iter().all(|p| p.contains("/objects/")),
                "a republish must not touch manifest, provenance or bundles: {new_puts:?}"
            );
        }
        let again = Lock::load(&out.join("lock.json")).unwrap();
        assert_eq!(again.manifest.blake3, manifest_blake3);
        assert_eq!(again.published_from.run, lock.published_from.run);
        drop(server);

        // Read-back disagreement: the bucket answers 412 (someone else's object
        // under this key) and the public copy is not our bytes.
        let mut routes: Vec<crate::test_corpus::http::tests::Route> = Vec::new();
        routes.push((
            ("PUT", leak(format!("/bucket/{OBJECTS_PREFIX}{alpha}"))),
            (412, Vec::new()),
        ));
        routes.push((
            ("GET", leak(format!("/{OBJECTS_PREFIX}{alpha}"))),
            (200, b"NOT-alpha".to_vec()),
        ));
        routes.push((
            ("PUT", leak(format!("/bucket/{OBJECTS_PREFIX}{beta}"))),
            (200, Vec::new()),
        ));
        routes.push((
            ("GET", leak(format!("/{OBJECTS_PREFIX}{beta}"))),
            (200, b"beta-bytes".to_vec()),
        ));
        let server = FakeServer::start(routes);
        let err = publish(&root, args(&server.base_url))
            .unwrap_err()
            .to_string();
        assert!(err.contains("failing closed"), "{err}");
        let requests = server.requests.lock().unwrap();
        assert!(
            !requests
                .iter()
                .any(|(m, p, _)| m == "PUT" && p.contains("/manifests/")),
            "no manifest is published when an object fails: {requests:?}"
        );
        drop(requests);
        unsafe {
            std::env::remove_var(ALLOW_PLAIN_HTTP_ENV);
            std::env::remove_var("R2_CORPUS_ACCESS_KEY_ID");
            std::env::remove_var("R2_CORPUS_SECRET_ACCESS_KEY");
            for name in [
                "GITHUB_SERVER_URL",
                "GITHUB_REPOSITORY",
                "GITHUB_SHA",
                "GITHUB_RUN_ID",
            ] {
                std::env::remove_var(name);
            }
        }
        let _ = fs::remove_dir_all(&root);
    }
}

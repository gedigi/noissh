//! Check a release archive's minisign 2 signature with noissh's own
//! verifier and the key built into it, as `noissh --upgrade-server` and
//! `noisshd upgrade` will. The release workflow runs it after signing, so a
//! release whose signature clients couldn't verify is never published.
//!
//! Usage: cargo run --example verify-release -- ARCHIVE SIGNATURE

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [archive, sig] = args.as_slice() else {
        eprintln!("usage: verify-release ARCHIVE SIGNATURE");
        std::process::exit(2);
    };
    let result = (|| {
        let key = noissh::release::pinned_key()?;
        let data = std::fs::read(archive).map_err(|e| format!("{archive}: {e}"))?;
        let sig = std::fs::read_to_string(sig).map_err(|e| format!("{sig}: {e}"))?;
        let asset = std::path::Path::new(archive)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("bad archive name")?;
        noissh::release::verify(&data, &sig, key, asset)
    })();
    match result {
        Ok(version) => println!("{archive}: signature verified (noissh v{version})"),
        Err(e) => {
            eprintln!("{archive}: {e}");
            std::process::exit(1);
        }
    }
}

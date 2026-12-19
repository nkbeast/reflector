//! Declares the cfg that `.cargo/config.toml` sets for the whole build, so the
//! compiler does not flag it as unexpected.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(reqwest_unstable)");
}

// cargo_44g.sh sets Z6M_AIRBENDER_PATCHED: the pipeline then has the shared-programs patch.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(z6m_airbender_patched)");
    println!("cargo::rerun-if-env-changed=Z6M_AIRBENDER_PATCHED");
    if std::env::var_os("Z6M_AIRBENDER_PATCHED").is_some() {
        println!("cargo::rustc-cfg=z6m_airbender_patched");
    }
}

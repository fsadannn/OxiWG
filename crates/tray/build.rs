//! Embeds the app icon into the Windows executable.

fn main() {
    println!("cargo:rerun-if-changed=oxiwg.rc");
    println!("cargo:rerun-if-changed=../../assets/icons/oxiwg.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("oxiwg.rc", embed_resource::NONE)
            .manifest_optional()
            .expect("compile the Windows resources");
    }
}

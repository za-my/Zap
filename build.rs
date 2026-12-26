fn main() {
    println!("cargo:rerun-if-changed=icon.rc");
    println!("cargo:rerun-if-changed=assets/zap.ico");
    let version = env!("CARGO_PKG_VERSION");
    let macros = [
        format!("ZAP_VERSION={}", version.replace('.', ",")),
        format!("ZAP_VERSION_STR=\"{version}\""),
    ];
    embed_resource::compile("icon.rc", macros)
        .manifest_required()
        .expect("Failed to embed Zap resources");
}

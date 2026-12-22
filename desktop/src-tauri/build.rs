fn main() {
    println!("cargo:rerun-if-changed=../web/dist/index.html");
    tauri_build::build();
}

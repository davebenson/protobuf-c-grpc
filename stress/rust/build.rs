// Generates the Rust code of ../stress.proto (needs protoc: set PROTOC, or
// have it on the PATH).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../stress.proto");
    tonic_prost_build::configure().compile_protos(&["../stress.proto"], &[".."])?;
    Ok(())
}

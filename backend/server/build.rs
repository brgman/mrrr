//! Generates Rust code from the `.proto` files in `/proto`.
//!
//! `protoc` (the protobuf compiler) comes from the `protoc-bin-vendored`
//! crate, so nothing has to be installed on the machine or in the image.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_root = PathBuf::from("../../proto");
    let protos = [
        proto_root.join("musicroom/v1/auth.proto"),
        proto_root.join("musicroom/v1/user.proto"),
        proto_root.join("musicroom/v1/profile.proto"),
        proto_root.join("musicroom/v1/friend.proto"),
    ];

    // Rebuild when a .proto changes.
    println!("cargo:rerun-if-changed={}", proto_root.display());

    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);

    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);

    tonic_prost_build::configure()
        // Client stubs are only used by our integration tests.
        .build_client(true)
        // Used by gRPC reflection to describe our API.
        .file_descriptor_set_path(out_dir.join("musicroom_v1_descriptor.bin"))
        .compile_with_config(config, &protos, &[proto_root])?;
    Ok(())
}

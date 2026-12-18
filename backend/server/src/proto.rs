//! Rust code generated from the `.proto` files by `build.rs`.
//! Nothing here is written by hand: edit `/proto`, then rebuild.

// Generated code does not follow our strict lints; it is not ours to fix.
#![allow(clippy::all, clippy::pedantic, clippy::nursery, clippy::unwrap_used)]
#![allow(clippy::expect_used, clippy::panic, dead_code, unreachable_pub)]

pub mod v1 {
    tonic::include_proto!("musicroom.v1");
}

/// Binary description of our API, used by gRPC reflection.
pub const FILE_DESCRIPTOR_SET: &[u8] =
    tonic::include_file_descriptor_set!("musicroom_v1_descriptor");

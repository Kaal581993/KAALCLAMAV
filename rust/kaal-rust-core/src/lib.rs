//! Unified C-ABI static library re-exporting all `rust-anything`-verified Rust ports for KAALCLAMAV.

pub use algorithms_rs::{kc_hash_bytes, rust_anything_kc_hash_bytes};
pub use behavior_engine_rs::{
    kaal_behavior_is_supply_chain_lolbin, rust_anything_kaal_behavior_is_supply_chain_lolbin,
};
pub use firewall_builder_rs::{
    kaal_fw_validate_ip_or_cidr, rust_anything_kaal_fw_validate_ip_or_cidr,
};
pub use ransomware_guard_rs::{kaal_shannon_entropy, rust_anything_kaal_shannon_entropy};

fn main() {
    // Only the ESP-IDF target needs the embuild link/environment plumbing.
    // Host builds (unit tests, clippy) must not require an ESP-IDF toolchain.
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "espidf") {
        embuild::espidf::sysenv::output();
    }
}

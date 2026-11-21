fn outside_the_startup_module() {
    let _ = crate::server::StartupFixedAuthority { _private: () };
}

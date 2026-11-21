fn outside_the_console_owner() {
    let _ = crate::main_fixed::MainFixedAuthority { _private: () };
}

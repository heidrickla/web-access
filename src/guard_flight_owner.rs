fn outside_the_wake_module() {
    let _ = crate::wake::FlightAuthority { _private: () };
}

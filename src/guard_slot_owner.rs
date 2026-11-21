fn outside_the_serving_module() {
    let _ = crate::server::SlotAuthority { _private: () };
}

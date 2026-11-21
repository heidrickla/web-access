fn outside_the_serving_module() {
    let _ = crate::server::ServingFixedAuthority { _private: () };
}

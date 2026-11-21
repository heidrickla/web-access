fn outside_the_directory_module() {
    let _ = crate::directory::DirectoryFixedAuthority { _private: () };
}

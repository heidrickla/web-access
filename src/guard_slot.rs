fn outside_the_connection_limiter() {
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let permit = semaphore.try_acquire_owned().unwrap();
    let _ = crate::socket::Slot::new(permit);
}

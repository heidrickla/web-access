fn outside_the_wake_pool() {
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let permit = semaphore.try_acquire_owned().unwrap();
    let _ = crate::socket::FlightPermit::new(permit);
}

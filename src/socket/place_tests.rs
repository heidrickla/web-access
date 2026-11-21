use super::*;
use crate::wake::{Outcome, Wakes, PLAN};

#[tokio::test]
async fn a_slot_refuses_a_fourth_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let slot = Slot::default();
    let first = slot.connect(addr).await.unwrap();
    let second = slot.clone().connect(addr).await.unwrap();
    let third = slot.connect(addr).await.unwrap();
    let error = slot.connect(addr).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "connection slot socket budget (3) exhausted"
    );
    drop((first, second, third));
}

#[tokio::test]
async fn a_slot_at_three_refuses_a_monitor_duplicate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let slot = Slot::default();
    let stream = slot.connect(addr).await.unwrap();
    let first = stream.monitor_handle().unwrap();
    let second = stream.monitor_handle().unwrap();
    let error = stream
        .monitor_handle()
        .err()
        .expect("third duplicate opened");
    assert_eq!(
        error.to_string(),
        "connection slot socket budget (3) exhausted"
    );
    drop((first, second));
}

#[tokio::test]
async fn a_slot_recovers_its_places_and_counts_a_surviving_duplicate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let slots = Arc::new(Semaphore::new(1));
    let slot = Slot::test_new(Arc::clone(&slots).try_acquire_owned().unwrap());
    let stream = slot.connect(addr).await.unwrap();
    let duplicate = stream.monitor_handle().unwrap();
    let other = slot.connect(addr).await.unwrap();

    drop((stream, other));
    let first = slot.connect(addr).await.unwrap();
    let second = slot.connect(addr).await.unwrap();
    assert!(
        slot.connect(addr).await.is_err(),
        "the duplicate still counts"
    );
    drop(duplicate);
    let third = slot.connect(addr).await.unwrap();

    drop((first, second, third));
    let stream = slot.connect(addr).await.unwrap();
    let duplicate = stream.monitor_handle().unwrap();
    let other = slot.connect(addr).await.unwrap();
    drop((slot, stream, other));
    assert_eq!(slots.available_permits(), 0, "the duplicate holds the slot");
    drop(duplicate);
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test]
async fn a_flight_refuses_a_third_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let wakes = Wakes::new(PLAN);
    let result = wakes
        .join_or_start((0, 0), move |flight| async move {
            let udp = WakeSocket::bind(flight.clone()).await.unwrap();
            let probe = flight.connect(addr).await.unwrap();
            let error = flight.connect(addr).await.unwrap_err();
            assert_eq!(error.to_string(), "wake flight socket budget (2) exhausted");
            drop(probe);
            let probe = flight.connect(addr).await.unwrap();
            drop((udp, probe));
            Ok(Outcome::Awake)
        })
        .await;
    assert_eq!(result, Ok(Outcome::Awake));
}

fn outside_the_socket_module(stream: tokio::net::TcpStream, slot: crate::socket::Slot) {
    let _ = crate::socket::Socket::new(stream, slot);
}

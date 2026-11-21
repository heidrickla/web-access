fn outside_the_socket_module(socket: &crate::socket::Socket) {
    let _ = socket.raw().try_write(&[0; 32 * 1024]);
}

fn outside_the_fixed_owners() {
    let _ = crate::socket::FixedPermit::acquire();
}

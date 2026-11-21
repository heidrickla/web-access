fn outside_the_fixed_owners(budget: &crate::socket::FixedSocketBudget) {
    let _ = crate::socket::FixedPermit::acquire(budget);
}

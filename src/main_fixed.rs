use crate::directory::{normalize_username, DirError, Directory};
use crate::socket::{FixedAllowance, FixedSocketBudget};
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub(crate) struct MainFixedAuthority {
    _private: (),
}

pub(crate) fn process_budget() -> &'static FixedSocketBudget {
    static FIXED_SOCKETS: LazyLock<FixedSocketBudget> =
        LazyLock::new(|| FixedSocketBudget::for_process(MainFixedAuthority { _private: () }));
    &FIXED_SOCKETS
}

pub(super) async fn verify_directory_password(
    directory: &Directory,
    budget: &FixedSocketBudget,
    account: &str,
    password: &str,
) -> Result<(), DirError> {
    let allowance = FixedAllowance::new(budget, MainFixedAuthority { _private: () });
    let probe = normalize_username(account).unwrap_or_default();
    directory
        .lookup_many(&allowance, password, &[probe])
        .await?;
    Ok(())
}

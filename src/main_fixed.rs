use crate::directory::{normalize_username, DirError, Directory};
use crate::socket::{self, FixedAllowance, FixedPermit, FixedSocketBudget};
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

/// What a command-line tool opens its connections against.
pub(super) fn console() -> FixedAllowance<'static> {
    FixedAllowance::new(process_budget(), MainFixedAuthority { _private: () })
}

/// Whether this process could listen on `addr`, as far as the address goes.
pub(super) async fn can_listen(addr: &str) -> std::io::Result<()> {
    let permit = FixedPermit::acquire(process_budget(), MainFixedAuthority { _private: () })?;
    socket::listen(permit, addr).await.map(drop)
}

pub(super) async fn verify_directory_password(
    directory: &Directory,
    account: &str,
    password: &str,
) -> Result<(), DirError> {
    let probe = normalize_username(account).unwrap_or_default();
    directory
        .lookup_many(&console(), password, &[probe])
        .await?;
    Ok(())
}

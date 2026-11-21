use crate::directory::{normalize_username, DirError, Directory};
use crate::socket::FixedAllowance;

#[derive(Clone, Copy)]
pub(crate) struct MainFixedAuthority {
    _private: (),
}

pub(super) async fn verify_directory_password(
    directory: &Directory,
    account: &str,
    password: &str,
) -> Result<(), DirError> {
    let allowance = FixedAllowance::new(MainFixedAuthority { _private: () });
    let probe = normalize_username(account).unwrap_or_default();
    directory
        .lookup_many(&allowance, password, &[probe])
        .await?;
    Ok(())
}

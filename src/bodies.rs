//! Request bodies read before their sender is known, held to one budget of bytes across every
//! connection.
//!
//! A body read before authentication is held in memory by whoever sends it: the routes that are
//! not self-gated read theirs before the gate is taken (`web::GATED_BODY_LIMIT`), a password
//! sign-in reads its form (`web::LOGIN_BODY_LIMIT`), and the identity provider's POST reads its
//! form and keeps it while its check waits (`sso::ACS_BODY_LIMIT`). Each reserves the most it may
//! read before reading anything, and a request that finds the budget spent is answered 503 at
//! once, so what the bodies hold together is `BODIES_HELD_MAX_BYTES` whatever the connection
//! count.

use crate::saml::{CHECKS_AT_ONCE, CHECKS_WAITING};
use crate::sso::ACS_BODY_LIMIT;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Bytes of request bodies held at once before their sender is known, 38,965,680: twice what the
/// identity provider's POSTs hold when every check runs and every place in its queue is taken,
/// `(CHECKS_AT_ONCE + CHECKS_WAITING) * ACS_BODY_LIMIT`. Half of it is room for the POSTs reading
/// toward a place in the queue, and for the other routes' bodies.
pub const BODIES_HELD_MAX_BYTES: usize = 2 * (CHECKS_AT_ONCE + CHECKS_WAITING) * ACS_BODY_LIMIT;

/// The bytes left for bodies, shared by every connection.
pub struct BodyBudget(Arc<Semaphore>);

impl BodyBudget {
    pub fn new() -> Self {
        Self(Arc::new(Semaphore::new(BODIES_HELD_MAX_BYTES)))
    }

    /// Room for a body of at most `most` bytes, taken at once or not at all. The room is given
    /// back when the permit is dropped, which is when the body is.
    pub fn reserve(&self, most: usize) -> Option<OwnedSemaphorePermit> {
        let most = u32::try_from(most).ok()?;
        Arc::clone(&self.0).try_acquire_many_owned(most).ok()
    }

    /// What is left of the budget.
    #[cfg(test)]
    pub fn left(&self) -> usize {
        self.0.available_permits()
    }
}

impl Default for BodyBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// The most a body may bring: what its length says, where it says one, within `limit`.
pub fn most_of(body: &axum::body::Body, limit: usize) -> usize {
    use axum::body::HttpBody;
    body.size_hint()
        .upper()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(limit, |n| n.min(limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budget_gives_out_its_bytes_and_no_more_and_takes_them_back() {
        let budget = BodyBudget::new();
        let most = budget
            .reserve(BODIES_HELD_MAX_BYTES)
            .expect("the whole budget");
        assert!(budget.reserve(1).is_none());
        assert_eq!(budget.left(), 0);
        drop(most);
        assert_eq!(budget.left(), BODIES_HELD_MAX_BYTES);
        assert!(budget.reserve(BODIES_HELD_MAX_BYTES + 1).is_none());
        assert!(budget.reserve(0).is_some());
    }

    #[test]
    fn a_body_reserves_its_length_or_else_its_limit() {
        assert_eq!(most_of(&axum::body::Body::from("abc"), 10), 3);
        assert_eq!(most_of(&axum::body::Body::from("a".repeat(20)), 10), 10);
        assert_eq!(most_of(&axum::body::Body::empty(), 10), 0);
        let stream = axum::body::Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
        >());
        assert_eq!(most_of(&stream, 10), 10);
    }
}

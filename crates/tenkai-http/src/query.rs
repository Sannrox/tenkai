//! Query-string extractor whose rejection uses the JSON error envelope.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::response::Response;
use serde::de::DeserializeOwned;

use crate::runtime::error_response;

/// Drop-in for `axum::extract::Query`: a query string that fails to
/// deserialize answers the framework's status with `{"error": ...}`, the
/// shape every other error uses, instead of a plain-text body.
pub(crate) struct Query<T>(pub T);

impl<T, S> FromRequestParts<S> for Query<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        axum::extract::Query::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(value)| Self(value))
            .map_err(|rejection| error_response(rejection.status(), rejection.body_text()))
    }
}

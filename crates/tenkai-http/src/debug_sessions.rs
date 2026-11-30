//! `/v1/debug-sessions` (ADR 0061, #1556): open, list, inspect and close
//! debug sessions, and request, approve and revoke their elevation (#1560).
//! The management operations hold every check.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};

use crate::query::Query;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::auth::{manage_result, parse_management_json, require_management};
use super::router::AppState;
use super::runtime::management_error;
use tenkai::management_operations::DebugSessionQuery;

pub(super) async fn open_debug_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let credential = match require_management(&headers) {
        Ok(credential) => credential,
        Err(error) => return *error,
    };
    let request = match parse_management_json(&body) {
        Ok(request) => request,
        Err(error) => return *error,
    };
    match state
        .management
        .open_debug_session(&credential, request)
        .await
    {
        Ok(session) => (StatusCode::CREATED, Json(session)).into_response(),
        Err(error) => management_error(error),
    }
}

pub(super) async fn list_debug_sessions(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DebugSessionQuery>,
    headers: HeaderMap,
) -> Response {
    let credential = match require_management(&headers) {
        Ok(credential) => credential,
        Err(error) => return *error,
    };
    manage_result(
        state
            .management
            .list_debug_sessions(&credential, query)
            .await,
    )
}

pub(super) async fn inspect_debug_session(
    State(state): State<Arc<AppState>>,
    Path(session): Path<String>,
    headers: HeaderMap,
) -> Response {
    let credential = match require_management(&headers) {
        Ok(credential) => credential,
        Err(error) => return *error,
    };
    manage_result(
        state
            .management
            .inspect_debug_session(&credential, &session)
            .await,
    )
}

pub(super) async fn close_debug_session(
    State(state): State<Arc<AppState>>,
    Path(session): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let credential = match require_management(&headers) {
        Ok(credential) => credential,
        Err(error) => return *error,
    };
    let request = match parse_management_json(&body) {
        Ok(request) => request,
        Err(error) => return *error,
    };
    let closed = state
        .management
        .close_debug_session(&credential, &session, request)
        .await;
    if closed.is_ok() {
        // Streams on other replicas see the close at their next recheck.
        state.debug_relay.end_all(
            &session,
            tenkai::debug_stream::Control::close(tenkai::debug_stream::CloseReason::SessionClosed),
        );
    }
    manage_result(closed)
}

pub(super) async fn request_debug_elevation(
    State(state): State<Arc<AppState>>,
    Path(session): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let credential = match require_management(&headers) {
        Ok(credential) => credential,
        Err(error) => return *error,
    };
    let request = match parse_management_json(&body) {
        Ok(request) => request,
        Err(error) => return *error,
    };
    match state
        .management
        .request_debug_elevation(&credential, &session, request)
        .await
    {
        Ok(elevation) => (StatusCode::CREATED, Json(elevation)).into_response(),
        Err(error) => management_error(error),
    }
}

pub(super) async fn list_debug_elevations(
    State(state): State<Arc<AppState>>,
    Path(session): Path<String>,
    headers: HeaderMap,
) -> Response {
    let credential = match require_management(&headers) {
        Ok(credential) => credential,
        Err(error) => return *error,
    };
    manage_result(
        state
            .management
            .list_debug_elevations(&credential, &session)
            .await,
    )
}

pub(super) async fn approve_debug_elevation(
    State(state): State<Arc<AppState>>,
    Path((session, elevation)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let credential = match require_management(&headers) {
        Ok(credential) => credential,
        Err(error) => return *error,
    };
    let request = match parse_management_json(&body) {
        Ok(request) => request,
        Err(error) => return *error,
    };
    manage_result(
        state
            .management
            .approve_debug_elevation(&credential, &session, &elevation, request)
            .await,
    )
}

pub(super) async fn revoke_debug_elevation(
    State(state): State<Arc<AppState>>,
    Path((session, elevation)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let credential = match require_management(&headers) {
        Ok(credential) => credential,
        Err(error) => return *error,
    };
    let request = match parse_management_json(&body) {
        Ok(request) => request,
        Err(error) => return *error,
    };
    manage_result(
        state
            .management
            .revoke_debug_elevation(&credential, &session, &elevation, request)
            .await,
    )
}

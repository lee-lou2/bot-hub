use axum::{
    extract::rejection::{JsonRejection, PathRejection, QueryRejection},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

pub type AppResult<T> = Result<T, AppError>;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{message}")]
    Api {
        status: StatusCode,
        code: &'static str,
        message: String,
    },
    #[error("rate limit exceeded")]
    RateLimited { retry_after_secs: u64 },
    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

impl AppError {
    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::BAD_REQUEST,
            code,
            message: message.into(),
        }
    }

    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::UNAUTHORIZED,
            code,
            message: message.into(),
        }
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::FORBIDDEN,
            code,
            message: message.into(),
        }
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::NOT_FOUND,
            code,
            message: message.into(),
        }
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::CONFLICT,
            code,
            message: message.into(),
        }
    }

    pub fn gone(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::GONE,
            code,
            message: message.into(),
        }
    }

    pub fn request_timeout(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::REQUEST_TIMEOUT,
            code,
            message: message.into(),
        }
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "payload_too_large",
            message: message.into(),
        }
    }

    pub fn range_not_satisfiable(message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::RANGE_NOT_SATISFIABLE,
            code: "range_not_satisfiable",
            message: message.into(),
        }
    }

    pub fn insufficient_storage(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::INSUFFICIENT_STORAGE,
            code,
            message: message.into(),
        }
    }

    pub fn service_unavailable(code: &'static str, message: impl Into<String>) -> Self {
        Self::Api {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code,
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            AppError::Api {
                status,
                code,
                message,
            } => (
                status,
                Json(ErrorEnvelope {
                    error: ErrorBody {
                        code,
                        message: &message,
                    },
                }),
            )
                .into_response(),
            AppError::RateLimited { retry_after_secs } => {
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ErrorEnvelope {
                        error: ErrorBody {
                            code: "rate_limited",
                            message: "too many requests; please retry later",
                        },
                    }),
                )
                    .into_response();
                if let Ok(val) = retry_after_secs.to_string().parse() {
                    resp.headers_mut().insert(header::RETRY_AFTER, val);
                }
                resp
            }
            AppError::Internal(msg) => {
                tracing::error!(error = %msg, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorEnvelope {
                        error: ErrorBody {
                            code: "internal_error",
                            message: "internal server error",
                        },
                    }),
                )
                    .into_response()
            }
        }
    }
}

impl From<JsonRejection> for AppError {
    fn from(err: JsonRejection) -> Self {
        match err {
            JsonRejection::BytesRejection(_) => {
                if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    AppError::payload_too_large("request body exceeds maximum allowed size")
                } else {
                    AppError::bad_request("invalid_body", "failed to read request body")
                }
            }
            JsonRejection::MissingJsonContentType(_) => {
                AppError::bad_request("invalid_content_type", "expected application/json")
            }
            JsonRejection::JsonDataError(e) => AppError::bad_request("invalid_json", e.body_text()),
            JsonRejection::JsonSyntaxError(_) => {
                AppError::bad_request("invalid_json", "malformed JSON body")
            }
            _ => AppError::bad_request("invalid_json", err.body_text()),
        }
    }
}

impl From<QueryRejection> for AppError {
    fn from(err: QueryRejection) -> Self {
        AppError::bad_request("invalid_query", err.body_text())
    }
}

impl From<PathRejection> for AppError {
    fn from(err: PathRejection) -> Self {
        AppError::bad_request("invalid_path", err.body_text())
    }
}

pub struct AppJson<T>(pub T);

impl<S, T> axum::extract::FromRequest<S> for AppJson<T>
where
    S: Send + Sync,
    axum::Json<T>: axum::extract::FromRequest<S, Rejection = JsonRejection>,
{
    type Rejection = AppError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        let axum::Json(value) = axum::Json::<T>::from_request(req, state).await?;
        Ok(AppJson(value))
    }
}

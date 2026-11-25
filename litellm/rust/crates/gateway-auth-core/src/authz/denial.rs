//! Why authz refuses a request, with what the Python proxy answers for it: the exception class,
//! the status, the `type` and `param`, and the message, whose opening sentence clients match on.

/// The exception class the Python proxy raises a denial as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::IntoStaticStr)]
pub enum Raised {
    #[strum(serialize = "ModelAccessDeniedProxyException")]
    ModelAccessDeniedProxy,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthzDenial {
    /// The key's model list does not reach the model.
    #[error(
        "The requested model '{model}' is not available for this API key, or the model name is invalid. Check the models available to you and try again."
    )]
    KeyModelAccess { model: String },
}

impl AuthzDenial {
    pub fn raised(&self) -> Raised {
        match self {
            Self::KeyModelAccess { .. } => Raised::ModelAccessDeniedProxy,
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::KeyModelAccess { .. } => 403,
        }
    }

    /// The `ProxyErrorTypes` value the proxy answers with.
    pub fn error_type(&self) -> &'static str {
        match self {
            Self::KeyModelAccess { .. } => "key_model_access_denied",
        }
    }

    pub fn param(&self) -> Option<&'static str> {
        match self {
            Self::KeyModelAccess { .. } => Some("model"),
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    fn a_key_model_denial_is_what_the_proxy_answers() {
        let denial = AuthzDenial::KeyModelAccess {
            model: "gpt".to_owned(),
        };

        assert_eq!(
            (
                <&str>::from(denial.raised()),
                denial.status(),
                denial.error_type(),
                denial.param(),
                denial.to_string(),
            ),
            (
                "ModelAccessDeniedProxyException",
                403,
                "key_model_access_denied",
                Some("model"),
                "The requested model 'gpt' is not available for this API key, or the model name is invalid. Check the models available to you and try again.".to_owned(),
            )
        );
    }
}

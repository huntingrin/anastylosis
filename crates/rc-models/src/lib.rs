//! rc-models: the model client surface.
//!
//! Wave 0 freezes the API only. No network calls happen in this build step and
//! every `Vision::describe` returns [`ModelError::NotConfigured`].

/// Configuration for a model endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelConfig {
    pub base_url: String,
    pub api_key: Option<String>,
    pub default_model: String,
    pub cheap_model: String,
    pub per_target_usd: f64,
}

/// Token/cost accounting for one model call.
#[derive(Debug, Clone, PartialEq)]
pub struct Usage {
    pub model: String,
    pub prompt_hash: String,
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub usd: f64,
}

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("model client is not configured in this build step")]
    NotConfigured,
}

/// One image + prompt -> a description plus usage accounting.
pub trait Vision {
    fn describe(&self, image_png: &[u8], prompt: &str) -> Result<(String, Usage), ModelError>;
}

/// Holds a configuration; does not open a connection.
#[derive(Debug, Clone)]
pub struct ModelClient {
    config: ModelConfig,
}

impl ModelClient {
    pub fn new(config: ModelConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ModelConfig {
        &self.config
    }
}

impl Vision for ModelClient {
    fn describe(&self, _image_png: &[u8], _prompt: &str) -> Result<(String, Usage), ModelError> {
        Err(ModelError::NotConfigured)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ModelConfig {
        ModelConfig {
            base_url: "https://example.invalid/v1".to_string(),
            api_key: None,
            default_model: "default".to_string(),
            cheap_model: "cheap".to_string(),
            per_target_usd: 0.25,
        }
    }

    #[test]
    fn vision_is_not_configured_yet() {
        let client = ModelClient::new(config());
        assert_eq!(client.config().cheap_model, "cheap");
        assert!(matches!(
            client.describe(b"png", "describe"),
            Err(ModelError::NotConfigured)
        ));
    }
}

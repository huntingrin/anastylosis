//! rc-emit: the Ring 2 surface.
//!
//! Wave 0 freezes the entry point. Emitting files from a run directory is not
//! implemented yet and always returns [`EmitError::NotImplemented`].

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stack {
    Web,
    Rust,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitReport {
    pub files: Vec<String>,
    pub claims_used: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum EmitError {
    #[error("emit is not implemented in this build step")]
    NotImplemented,
}

/// Emit a new artifact set from the evidence in `run_dir`.
pub fn emit(_run_dir: &Path, _stack: Stack) -> anyhow::Result<EmitReport> {
    Err(EmitError::NotImplemented.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_is_not_implemented_yet() {
        let result = emit(Path::new("does-not-matter"), Stack::Web);
        assert!(result.is_err());
    }
}

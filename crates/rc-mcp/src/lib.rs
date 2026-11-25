//! rc-mcp: the MCP stdio server surface.
//!
//! Wave 0 freezes the entry point. Serving MCP over stdio is not implemented
//! yet, so [`serve_stdio`] returns [`McpError::NotImplemented`] immediately
//! instead of blocking on stdin.

#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error("MCP server not implemented in this build step")]
    NotImplemented,
}

/// Run the MCP server on stdio. Returns an error in this build step.
pub fn serve_stdio() -> anyhow::Result<()> {
    Err(McpError::NotImplemented.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_server_is_not_implemented_yet() {
        assert!(serve_stdio().is_err());
    }
}

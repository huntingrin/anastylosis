//! rc-mcp: the MCP stdio server surface.
//!
//! A synchronous, newline-delimited JSON-RPC 2.0 server speaking MCP
//! `2024-11-05`. [`serve_stdio`] is the process entry point; [`serve`] takes
//! any reader/writer pair so the protocol can be driven from tests without a
//! subprocess. Only protocol messages are ever written to the output stream;
//! diagnostics belong on stderr.

mod tools;

use anyhow::Result;
use serde_json::{Value, json};

const PROTOCOL_VERSION: &str = "2024-11-05";
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INTERNAL_ERROR: i64 = -32603;

/// Run the MCP server on the process's stdin/stdout.
pub fn serve_stdio() -> Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve(stdin.lock(), stdout.lock())
}

/// Serve newline-delimited JSON-RPC from `input`, writing responses to
/// `output`. Returns when the input is exhausted.
pub fn serve<R: std::io::BufRead, W: std::io::Write>(input: R, mut output: W) -> Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle_line(&line) {
            serde_json::to_writer(&mut output, &response)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
    Ok(())
}

fn handle_line(line: &str) -> Option<Value> {
    let request: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(_) => return Some(error_response(Value::Null, PARSE_ERROR, "Parse error")),
    };

    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let Some(object) = request.as_object() else {
        return Some(error_response(id, INVALID_REQUEST, "Invalid Request"));
    };
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return Some(error_response(id, INVALID_REQUEST, "Invalid Request"));
    };

    // Notifications never get a response, even for an unknown method.
    if method.starts_with("notifications/") || object.get("id").is_none() {
        return None;
    }

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "rc", "version": env!("CARGO_PKG_VERSION")},
            },
        }),
        "ping" => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {"tools": tools::definitions()},
        }),
        "tools/call" => {
            let params = object.get("params").cloned().unwrap_or(Value::Null);
            // A tool must never take the server down, so catch panics here.
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tools::call(&params)));
            match outcome {
                Ok(Ok(value)) => {
                    json!({"jsonrpc": "2.0", "id": id, "result": tool_result(value, false)})
                }
                Ok(Err(error)) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": tool_result(Value::String(format!("{error}")), true),
                }),
                Err(_) => {
                    return Some(error_response(
                        id,
                        INTERNAL_ERROR,
                        "Internal error: tool panicked",
                    ));
                }
            }
        }
        _ => return Some(error_response(id, METHOD_NOT_FOUND, "Method not found")),
    };

    Some(response)
}

fn tool_result(value: Value, is_error: bool) -> Value {
    let text = match value {
        Value::String(text) => text,
        other => serde_json::to_string(&other).unwrap_or_else(|_| "null".to_string()),
    };
    json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Drive one or more raw lines through `serve` and return the parsed
    /// response objects (blank/notification lines produce nothing).
    fn exchange(lines: &[&str]) -> Vec<Value> {
        let input = lines.join("\n") + "\n";
        let mut output = Vec::new();
        serve(std::io::Cursor::new(input.into_bytes()), &mut output).expect("serve");
        String::from_utf8(output)
            .expect("utf8")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("response is json"))
            .collect()
    }

    fn request(id: u64, method: &str, params: Value) -> String {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string()
    }

    fn call_tool(id: u64, name: &str, arguments: Value) -> String {
        request(
            id,
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        )
    }

    fn tool_text(response: &Value) -> String {
        response["result"]["content"][0]["text"]
            .as_str()
            .expect("content text")
            .to_string()
    }

    #[test]
    fn initialize_returns_protocol_and_server_info() {
        let responses = exchange(&[&request(1, "initialize", json!({}))]);
        assert_eq!(responses.len(), 1);
        let result = &responses[0]["result"];
        assert_eq!(result["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(result["serverInfo"]["name"], "rc");
        assert_eq!(result["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(result["capabilities"]["tools"], json!({}));
    }

    #[test]
    fn initialized_notification_gets_no_response() {
        let responses = exchange(&[
            &request(1, "initialize", json!({})),
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        ]);
        assert_eq!(responses.len(), 1);
    }

    #[test]
    fn tools_list_has_exactly_the_ten_tools() {
        let responses = exchange(&[&request(2, "tools/list", json!({}))]);
        let tools = responses[0]["result"]["tools"]
            .as_array()
            .expect("tools array");
        let names: Vec<&str> = tools
            .iter()
            .map(|tool| tool["name"].as_str().expect("tool name"))
            .collect();
        let expected = [
            "rc_probe",
            "rc_run",
            "rc_claims",
            "rc_spec",
            "rc_emit",
            "rc_gate",
            "rc_report",
            "rc_ledger_diff",
            "rc_budget",
            "rc_drivers",
        ];
        assert_eq!(names, expected);
        assert!(
            tools
                .iter()
                .all(|tool| tool["inputSchema"]["type"] == "object")
        );
    }

    #[test]
    fn unknown_method_is_method_not_found() {
        let responses = exchange(&[&request(3, "does/not/exist", json!({}))]);
        assert_eq!(responses[0]["error"]["code"], METHOD_NOT_FOUND);
        assert_eq!(responses[0]["id"], 3);
    }

    #[test]
    fn malformed_line_is_parse_error_and_server_continues() {
        let responses = exchange(&["{not json", &request(5, "ping", json!({}))]);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["error"]["code"], PARSE_ERROR);
        assert_eq!(responses[1]["id"], 5);
        assert_eq!(responses[1]["result"], json!({}));
    }

    #[test]
    fn drivers_returns_six_entries() {
        let responses = exchange(&[&call_tool(6, "rc_drivers", json!({}))]);
        assert_eq!(responses[0]["result"]["isError"], false);
        let drivers: Value = serde_json::from_str(&tool_text(&responses[0])).expect("json");
        assert_eq!(drivers.as_array().expect("array").len(), 6);
        assert!(
            drivers
                .as_array()
                .unwrap()
                .iter()
                .any(|driver| driver["id"] == "rc-driver-mock")
        );
    }

    #[test]
    fn probe_on_a_text_file_reports_counts_without_network() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("note.txt");
        std::fs::write(&path, b"hello anastylosis").expect("write");

        let responses = exchange(&[&call_tool(
            7,
            "rc_probe",
            json!({"target": path.to_string_lossy()}),
        )]);
        assert_eq!(responses[0]["result"]["isError"], false);
        let probe: Value = serde_json::from_str(&tool_text(&responses[0])).expect("json");
        assert_eq!(probe["counts"]["total"], 1);
        assert_eq!(probe["graph"]["nodes"][0]["format"], "text");
    }

    #[test]
    fn gate_on_a_missing_run_dir_is_a_tool_error() {
        let missing = std::env::temp_dir().join("rc-mcp-definitely-missing-run");
        let responses = exchange(&[&call_tool(
            8,
            "rc_gate",
            json!({"run_dir": missing.to_string_lossy(), "level": "L2"}),
        )]);
        assert_eq!(responses[0]["result"]["isError"], true);
        assert!(responses[0].get("error").is_none());
    }

    #[test]
    fn panicking_tool_is_internal_error_and_server_survives() {
        let responses = exchange(&[
            &call_tool(9, "__panic", json!({})),
            &request(10, "ping", json!({})),
        ]);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["error"]["code"], INTERNAL_ERROR);
        assert_eq!(responses[1]["id"], 10);
        assert_eq!(responses[1]["result"], json!({}));
    }

    #[test]
    fn budget_without_a_run_dir_reports_environment_defaults() {
        let responses = exchange(&[&call_tool(11, "rc_budget", json!({}))]);
        let budget: Value = serde_json::from_str(&tool_text(&responses[0])).expect("json");
        assert_eq!(budget["spent_usd"], 0.0);
        assert!(budget["per_target_usd"].as_f64().expect("number") >= 0.0);
        assert!(budget["remaining_usd"].as_f64().expect("number") >= 0.0);
    }
}

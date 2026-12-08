//! JSON-RPC 2.0 MCP `stdio` server dynamically exposing `consult_<agent>` and `dispatch_<agent>`.

use std::io::{BufRead, Write};

use serde_json::{Value, json};

use crate::client::{
    AsyncInvokeParams, AsyncOutcome, ConsultClient, SyncInvokeParams, SyncOutcome,
};
use crate::error::ClientError;
use crate::transport::VsockStreamFactory;

/// MCP protocol version answered during `initialize` when the client requests none or one this
/// server does not support.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// MCP protocol versions this server speaks; the tool listing and calling it uses are the same in
/// each, so a client requesting any of them gets that version back.
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

/// Runs the JSON-RPC 2.0 MCP `stdio` loop reading newline-delimited requests from `reader` and
/// writing newline-delimited responses to `writer`.
///
/// # Errors
///
/// Returns [`ClientError`] only if reading from `reader` or writing to `writer` fails.
pub fn run_mcp_server<F, R, W>(factory: &F, mut reader: R, mut writer: W) -> Result<(), ClientError>
where
    F: VsockStreamFactory + ?Sized,
    R: BufRead,
    W: Write,
{
    let client = ConsultClient::new(factory);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let request: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let err_resp = jsonrpc_error(&Value::Null, -32700, &format!("parse error: {err}"));
                write_json_line(&mut writer, &err_resp)?;
                continue;
            }
        };

        let Some(req_id) = request.get("id") else {
            // JSON-RPC notifications have no `id` and expect no reply.
            continue;
        };
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let params = request.get("params").unwrap_or(&Value::Null);

        let response = match method {
            "initialize" => handle_initialize(req_id, params),
            "ping" => jsonrpc_result(req_id, &json!({})),
            "tools/list" => handle_tools_list(req_id, &client),
            "tools/call" => handle_tools_call(req_id, params, &client),
            other => jsonrpc_error(req_id, -32601, &format!("method not found: '{other}'")),
        };

        write_json_line(&mut writer, &response)?;
    }

    Ok(())
}

fn handle_initialize(id: &Value, params: &Value) -> Value {
    let protocol_version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|requested| SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(requested))
        .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);

    jsonrpc_result(
        id,
        &json!({
            "protocolVersion": protocol_version,
            "capabilities": {
                "tools": {
                    "listChanged": false
                }
            },
            "serverInfo": {
                "name": "ma-consult",
                "version": env!("CARGO_PKG_VERSION")
            }
        }),
    )
}

fn handle_tools_list<F: VsockStreamFactory + ?Sized>(
    id: &Value,
    client: &ConsultClient<'_, F>,
) -> Value {
    let targets = match client.list_targets() {
        Ok(list) => list,
        Err(err) => {
            return jsonrpc_error(
                id,
                -32000,
                &format!("failed fetching consultation targets: {err}"),
            );
        }
    };

    let mut tools = Vec::new();
    for target in targets {
        let input_schema: Value = serde_json::from_str(&target.input_schema_json)
            .unwrap_or_else(|_| json!({"type": "object"}));

        if target.modes.iter().any(|m| m == "sync") {
            tools.push(json!({
                "name": format!("consult_{}", target.name),
                "description": format!(
                    "Synchronously consult Micro Agent '{}' ({}): {}",
                    target.agent, target.version, target.description
                ),
                "inputSchema": input_schema.clone()
            }));
        }
        if target.modes.iter().any(|m| m == "async") {
            tools.push(json!({
                "name": format!("dispatch_{}", target.name),
                "description": format!(
                    "Asynchronously dispatch Micro Agent '{}' ({}): {}",
                    target.agent, target.version, target.description
                ),
                "inputSchema": input_schema
            }));
        }
    }

    jsonrpc_result(id, &json!({ "tools": tools }))
}

fn handle_tools_call<F: VsockStreamFactory + ?Sized>(
    id: &Value,
    params: &Value,
    client: &ConsultClient<'_, F>,
) -> Value {
    let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(id, -32602, "tools/call requires params.name");
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let input_json = serde_json::to_string(&arguments).unwrap_or_else(|_| "{}".to_owned());

    if let Some(target_name) = tool_name.strip_prefix("consult_") {
        return call_sync_tool(id, target_name, input_json, client);
    }
    if let Some(target_name) = tool_name.strip_prefix("dispatch_") {
        return call_async_tool(id, target_name, input_json, client);
    }

    jsonrpc_error(
        id,
        -32602,
        &format!(
            "unknown consultation tool '{tool_name}' (expected consult_<agent> or dispatch_<agent>)"
        ),
    )
}

fn call_sync_tool<F: VsockStreamFactory + ?Sized>(
    id: &Value,
    target_name: &str,
    input_json: String,
    client: &ConsultClient<'_, F>,
) -> Value {
    match client.invoke_sync(&SyncInvokeParams {
        target: target_name.to_owned(),
        input_json,
        attachments: Vec::new(),
        timeout_ms: None,
        idempotency_key: None,
    }) {
        Ok(SyncOutcome::Ok {
            invocation_id,
            output,
            artifacts,
        }) => mcp_tool_result(
            id,
            &json!({
                "status": "ok",
                "invocation_id": invocation_id,
                "output": output,
                "artifacts": artifacts
            }),
            false,
        ),
        Ok(SyncOutcome::Error {
            code,
            message,
            retryable,
            invocation_id,
        }) => mcp_error_tool_result(id, &code, &message, retryable, invocation_id.as_deref()),
        Err(err) => mcp_error_tool_result(id, "transport_error", &err.to_string(), true, None),
    }
}

fn call_async_tool<F: VsockStreamFactory + ?Sized>(
    id: &Value,
    target_name: &str,
    input_json: String,
    client: &ConsultClient<'_, F>,
) -> Value {
    match client.invoke_async(&AsyncInvokeParams {
        target: target_name.to_owned(),
        input_json,
        attachments: Vec::new(),
        idempotency_key: None,
    }) {
        Ok(AsyncOutcome::Accepted { invocation_id }) => mcp_tool_result(
            id,
            &json!({
                "status": "accepted",
                "invocation_id": invocation_id
            }),
            false,
        ),
        Ok(AsyncOutcome::Error {
            code,
            message,
            retryable,
            invocation_id,
        }) => mcp_error_tool_result(id, &code, &message, retryable, invocation_id.as_deref()),
        Err(err) => mcp_error_tool_result(id, "transport_error", &err.to_string(), true, None),
    }
}

fn mcp_error_tool_result(
    id: &Value,
    code: &str,
    message: &str,
    retryable: bool,
    invocation_id: Option<&str>,
) -> Value {
    mcp_tool_result(
        id,
        &json!({
            "status": "error",
            "code": code,
            "message": message,
            "retryable": retryable,
            "invocation_id": invocation_id
        }),
        true,
    )
}

fn mcp_tool_result(id: &Value, body: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_owned());
    jsonrpc_result(
        id,
        &json!({
            "content": [{
                "type": "text",
                "text": text
            }],
            "isError": is_error
        }),
    )
}

fn jsonrpc_result(id: &Value, result: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> Result<(), ClientError> {
    let serialized = serde_json::to_string(value).map_err(|err| {
        ClientError::protocol(format!("failed serializing JSON-RPC frame: {err}"))
    })?;
    writeln!(writer, "{serialized}")?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn negotiated(requested: &str) -> Value {
        let resp = handle_initialize(&json!(1), &json!({ "protocolVersion": requested }));
        resp["result"]["protocolVersion"].clone()
    }

    #[test]
    fn initialize_echoes_supported_protocol_versions() {
        for version in SUPPORTED_MCP_PROTOCOL_VERSIONS {
            assert_eq!(negotiated(version), json!(version));
        }
    }

    #[test]
    fn initialize_answers_unknown_protocol_versions_with_the_default() {
        assert_eq!(
            negotiated("1999-01-01"),
            json!(DEFAULT_MCP_PROTOCOL_VERSION)
        );
        let resp = handle_initialize(&json!(1), &json!({}));
        assert_eq!(
            resp["result"]["protocolVersion"],
            json!(DEFAULT_MCP_PROTOCOL_VERSION)
        );
    }
}

//! CEL expression evaluation for Flow filters, `when` guards, `concurrency.group`, and step inputs.

use std::backtrace::Backtrace;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::sync::Arc;

use cel_interpreter::objects::{Key, Map};
use cel_interpreter::{Context, Program, Value as CelValue};
use serde_json::{Map as JsonMap, Number, Value};

/// Error returned while compiling or evaluating a CEL expression.
#[derive(Debug)]
pub struct CelError {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    Compile(String),
    Eval(String),
    TypeMismatch {
        expected: &'static str,
        actual: String,
    },
}

impl CelError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when CEL syntax compilation failed.
    #[must_use]
    pub fn is_compile(&self) -> bool {
        matches!(self.kind, ErrorKind::Compile(_))
    }

    /// Returns `true` when the evaluated value had a different type than expected.
    #[must_use]
    pub fn is_type_mismatch(&self) -> bool {
        matches!(self.kind, ErrorKind::TypeMismatch { .. })
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for CelError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::Compile(msg) => write!(f, "CEL compile error: {msg}"),
            ErrorKind::Eval(msg) => write!(f, "CEL evaluation error: {msg}"),
            ErrorKind::TypeMismatch { expected, actual } => {
                write!(f, "CEL type mismatch: expected {expected}, got {actual}")
            }
        }
    }
}

impl Error for CelError {}

/// Evaluation context carrying `event`, `input`, and completed `steps` outputs.
#[derive(Debug, Clone, Default)]
pub struct CelContext {
    event: Value,
    input: Value,
    steps: BTreeMap<String, Value>,
}

impl CelContext {
    /// Creates an empty [`CelContext`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            event: Value::Object(JsonMap::new()),
            input: Value::Object(JsonMap::new()),
            steps: BTreeMap::new(),
        }
    }

    /// Attaches a canonical `event` JSON object.
    #[must_use]
    pub fn with_event(mut self, event: Value) -> Self {
        self.event = event;
        self
    }

    /// Attaches the top-level Flow Run `input` JSON value.
    #[must_use]
    pub fn with_input(mut self, input: Value) -> Self {
        self.input = input;
        self
    }

    /// Records the validated `output` JSON for a completed upstream step.
    #[must_use]
    pub fn with_step_output(mut self, step_id: impl Into<String>, output: Value) -> Self {
        let mut entry = JsonMap::new();
        entry.insert("output".to_owned(), output);
        self.steps.insert(step_id.into(), Value::Object(entry));
        self
    }

    /// Records full step metadata (`output`, `status`, `artifacts`) for an upstream step.
    pub fn insert_step_state(&mut self, step_id: impl Into<String>, state: Value) {
        self.steps.insert(step_id.into(), state);
    }

    fn build_interpreter_context(&self) -> Context<'static> {
        let mut ctx = Context::default();
        ctx.add_variable_from_value("event", json_to_cel(&self.event));
        ctx.add_variable_from_value("input", json_to_cel(&self.input));

        let steps_map: JsonMap<String, Value> = self
            .steps
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        ctx.add_variable_from_value("steps", json_to_cel(&Value::Object(steps_map)));
        ctx
    }
}

/// Evaluates `expr` against `ctx` and converts the result into a [`serde_json::Value`].
///
/// # Errors
///
/// Returns [`CelError`] if compilation or evaluation fails.
pub fn eval_json(expr: &str, ctx: &CelContext) -> Result<Value, CelError> {
    let val = eval_raw(expr, ctx)?;
    cel_to_json(&val)
}

/// Evaluates `expr` against `ctx` and requires a boolean result.
///
/// # Errors
///
/// Returns [`CelError`] if compilation/evaluation fails or the result is not a boolean.
pub fn eval_bool(expr: &str, ctx: &CelContext) -> Result<bool, CelError> {
    let val = eval_raw(expr, ctx)?;
    match val {
        CelValue::Bool(b) => Ok(b),
        other => Err(CelError::new(ErrorKind::TypeMismatch {
            expected: "bool",
            actual: format!("{other:?}"),
        })),
    }
}

/// Evaluates `expr` against `ctx` and requires a string result.
///
/// # Errors
///
/// Returns [`CelError`] if compilation/evaluation fails or the result is not a string.
pub fn eval_string(expr: &str, ctx: &CelContext) -> Result<String, CelError> {
    let val = eval_raw(expr, ctx)?;
    match val {
        CelValue::String(s) => Ok((*s).clone()),
        other => Err(CelError::new(ErrorKind::TypeMismatch {
            expected: "string",
            actual: format!("{other:?}"),
        })),
    }
}

fn eval_raw(expr: &str, ctx: &CelContext) -> Result<CelValue, CelError> {
    if expr.trim().is_empty() {
        return Err(CelError::new(ErrorKind::Compile(
            "CEL expression must not be empty".to_owned(),
        )));
    }
    let program =
        Program::compile(expr).map_err(|err| CelError::new(ErrorKind::Compile(err.to_string())))?;
    let interp_ctx = ctx.build_interpreter_context();
    program
        .execute(&interp_ctx)
        .map_err(|err| CelError::new(ErrorKind::Eval(err.to_string())))
}

fn json_to_cel(value: &Value) -> CelValue {
    match value {
        Value::Null => CelValue::Null,
        Value::Bool(b) => CelValue::Bool(*b),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                CelValue::Int(i)
            } else if let Some(u) = num.as_u64() {
                CelValue::UInt(u)
            } else {
                CelValue::Float(num.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => CelValue::String(Arc::new(s.clone())),
        Value::Array(items) => {
            let list: Vec<CelValue> = items.iter().map(json_to_cel).collect();
            CelValue::List(Arc::new(list))
        }
        Value::Object(map) => {
            let mut entries: HashMap<Key, CelValue> = HashMap::with_capacity(map.len());
            for (k, v) in map {
                entries.insert(Key::String(Arc::new(k.clone())), json_to_cel(v));
            }
            CelValue::Map(Map {
                map: Arc::new(entries),
            })
        }
    }
}

fn cel_to_json(value: &CelValue) -> Result<Value, CelError> {
    match value {
        CelValue::Null => Ok(Value::Null),
        CelValue::Bool(b) => Ok(Value::Bool(*b)),
        CelValue::Int(i) => Ok(Value::Number(Number::from(*i))),
        CelValue::UInt(u) => Ok(Value::Number(Number::from(*u))),
        CelValue::Float(f) => Number::from_f64(*f).map(Value::Number).ok_or_else(|| {
            CelError::new(ErrorKind::Eval(format!(
                "non-finite float cannot be represented in JSON: {f}"
            )))
        }),
        CelValue::String(s) => Ok(Value::String((**s).clone())),
        CelValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(cel_to_json(item)?);
            }
            Ok(Value::Array(out))
        }
        CelValue::Map(map) => {
            let mut out = JsonMap::with_capacity(map.map.len());
            for (k, v) in map.map.iter() {
                let key_str = match k {
                    Key::String(s) => (**s).clone(),
                    Key::Int(i) => i.to_string(),
                    Key::Uint(u) => u.to_string(),
                    Key::Bool(b) => b.to_string(),
                };
                out.insert(key_str, cel_to_json(v)?);
            }
            Ok(Value::Object(out))
        }
        other => Err(CelError::new(ErrorKind::Eval(format!(
            "unsupported CEL value for JSON conversion: {other:?}"
        )))),
    }
}

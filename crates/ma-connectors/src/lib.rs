//! Compiled-in GitHub and GitLab Connectors (push webhooks, conditional `ETag` polling)
//! and host-only approval-gated Action execution.

pub mod actions;
pub mod github;
pub mod gitlab;
mod http;
pub mod normalize;
pub mod poller;
pub mod registry;

pub use actions::{ActionDispatchOutcome, ActionDispatchSpec, ActionError, ActionExecutor};
pub use github::{ClockFn, DEFAULT_GITHUB_API_BASE_URL, GithubConnector};
pub use gitlab::{DEFAULT_GITLAB_API_BASE_URL, GitlabConnector};
pub use poller::{ConnectorPoller, PolledTriggerEvents};
pub use registry::ConnectorRegistry;

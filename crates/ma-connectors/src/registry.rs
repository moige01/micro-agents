//! Registry of compiled-in external system Connectors (`github`, `gitlab`, and custom test doubles).

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;

use ma_core::traits::Connector;

use crate::github::GithubConnector;
use crate::gitlab::GitlabConnector;

/// Registry mapping Connector names (`"github"`, `"gitlab"`, ...) to implementations.
#[derive(Clone, Default)]
pub struct ConnectorRegistry {
    connectors: BTreeMap<String, Arc<dyn Connector>>,
}

impl Debug for ConnectorRegistry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.connectors.keys().map(String::as_str).collect();
        f.debug_struct("ConnectorRegistry")
            .field("connectors", &names)
            .finish()
    }
}

impl ConnectorRegistry {
    /// Creates an empty [`ConnectorRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`ConnectorRegistry`] pre-populated with the built-in GitHub and GitLab Connectors.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Arc::new(GithubConnector::new()));
        reg.register(Arc::new(GitlabConnector::new()));
        reg
    }

    /// Registers or replaces a [`Connector`] under its static [`Connector::name`].
    pub fn register(&mut self, connector: Arc<dyn Connector>) {
        self.connectors
            .insert(connector.name().to_owned(), connector);
    }

    /// Looks up a [`Connector`] by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn Connector>> {
        self.connectors.get(name).map(Arc::clone)
    }

    /// Returns all registered Connector names in sorted order.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.connectors.keys().map(String::as_str).collect()
    }
}

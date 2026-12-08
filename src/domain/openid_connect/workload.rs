/// Workloads that Identity recognizes on its internal management API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltInWorkload {
    Login,
    Console,
}

/// An authenticated internal API caller. The domain and application layers
/// only ever see this value; they never observe how the workload proved its
/// identity (static token, Kubernetes ServiceAccount JWT, mTLS, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedWorkload(pub BuiltInWorkload);

#[async_trait::async_trait]
pub trait WorkloadAuthenticator: Send + Sync {
    /// Authenticates a bearer credential and returns the workload it belongs
    /// to, or `None` when the credential is unknown or invalid.
    async fn authenticate(&self, token: &str) -> Option<AuthenticatedWorkload>;
}

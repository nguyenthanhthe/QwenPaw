//! QwenPaw Hub control plane, runtime provisioners, multi-tenant model gateway,
//! remote-access relay, public tunnel manager, and Langfuse observability exporter.

#![forbid(unsafe_code)]

pub mod control;
pub mod model_gateway;
pub mod observability;
pub mod provisioner;
pub mod remote_access;
pub mod tunnel;

pub use control::{
    CredentialRecord, HubAuditEntry, HubControlService, HubImageRecord, HubOverview,
    HubPawAppRecord, HubRuntime, HubSettings, HubUser, RuntimeStartPolicy, RuntimeState,
    HUB_SCHEMA_GENERATION,
};
pub use model_gateway::{
    BudgetSummary, GatewayAnalyticsRow, GatewayChatResponse, ModelGateway, TenantKeyRecord,
};
pub use observability::{
    IngestionEventKind, LangfuseExporter, ObservabilityConfig, TraceObservation,
};
#[cfg(unix)]
pub use provisioner::UnixSocketDockerTransport;
pub use provisioner::{
    decode_docker_log_stream, DockerApiResponse, DockerEngineTransport, DockerProvisioner,
    HttpDockerTransport, LocalProvisioner, RuntimeProvisioner, RuntimeProvisionerAvailability,
    RuntimeSpec,
};
pub use remote_access::{
    decode_frame, encode_frame, EnrollmentState, PlatformRuntimeConnection, RelayFrame,
    RelayFrameType, RemoteAccessConfig, RemoteOperation, RemoteOperationHandler,
    RemoteOperationResult, CONSOLE_REQUEST_OP, RELAY_PROTOCOL_VERSION,
};
pub use tunnel::{
    extract_trycloudflare_url, StaticTunnelDriver, TunnelConfig, TunnelDriver, TunnelInfo,
    TunnelKind, TunnelManager, TunnelState, TunnelStatus,
};

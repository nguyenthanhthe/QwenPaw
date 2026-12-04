//! Native Rust browser control plane for QwenPaw.
//!
//! Provides unified browser SDK contracts, an async Chrome DevTools Protocol
//! (CDP) WebSocket client, the Chrome extension Native Messaging bridge hub,
//! owner-scoped session kernel management, and pure-Rust screenshot utilities.

#![forbid(unsafe_code)]

pub mod cdp;
pub mod chrome_bridge;
pub mod contracts;
pub mod kernel;
pub mod screenshot;

pub use cdp::{CdpClient, CdpEvent, CdpNavigateResult, CdpTargetInfo};
pub use chrome_bridge::{
    close_code_catalog, contract_snapshot, BridgeLifecycleView, BridgeProbeCheck,
    BridgeSelfTestResult, BridgeSnapshot, BridgeTraceResponse, ChromeBridgeHub,
    ChromeConnectionStatus, CommandExecutionResponse, CommandFactProjection, CommandObservedState,
    CommandReceipt, CommandStatusResponse, ReceiptState, DEFAULT_REQUEST_TIMEOUT_SECONDS,
    DEFAULT_WS_URL, EXTENSION_COMMANDS, MIN_COMPATIBLE_PROTOCOL_VERSION, MIN_HEALTHY_PLUGIN_BUILD,
    NM_CLOSE_FRAME_PROTOCOL, NM_CLOSE_INBOUND_TOO_LARGE, NM_CLOSE_INTERNAL_ERROR,
    NM_CLOSE_STDIN_EOF, NM_MAX_INBOUND_BYTES, NM_MAX_OUTBOUND_BYTES, PROTOCOL_VERSION,
};
pub use contracts::{
    classify_browser_error, ActionLevel, ActionResult, ApprovalRequest, BrowserActionRequest,
    BrowserActionResponse, BrowserError, BrowserErrorCode, BrowserOwner, BrowserRuntimeConfig,
    CapabilityVerdict, Condition, Context, ContextVersion, Coverage, CoverageGap, CoverageGapStage,
    CurrentSurface, DialogInfo, ErrorCategory, ErrorCause, ErrorClassification, EventInterrupt,
    ExecRequest, ExecResult, FileChooserInfo, LocatorStep, NetworkResponse, Observation,
    ObservedElement, PageRef, ReadResult, ReadSegment, RegionSummary, ResourceHandle,
    RuntimeCapability, RuntimeStatus, SessionStatus, TokenVerdict, Variant,
    COMPUTER_USE_PROTOCOL_VERSION,
};
pub use kernel::{BrowserKernelManager, BrowserService, WatchdogHandle};
pub use screenshot::{
    decode_base64_image, encode_rgba_to_jpeg, encode_rgba_to_png, normalize_screenshot_path,
    save_screenshot_bytes, DesktopScreenshotter, ScreenCaptureBackend, ScreenshotFormat,
    ScreenshotResult,
};

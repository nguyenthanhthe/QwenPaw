# Port map: QwenPaw

18 of 280 units have a Rust port; no original changed since it was recorded.

## Ports

| Unit | Crate | In Rust | Kept in the original | Cases | Last diff | Original | Last change |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| `src/qwenpaw/agents/tools/_html_to_markdown.py` | `rust/html-md-rs` | `html_to_markdown` | - | 300 | not run | unchanged | none |
| `src/qwenpaw/agents/utils/media_token_estimate.py` | `rust/media-tokens-rs` | `estimate_inline_media_tokens`, `estimate_data_url_tokens`, `iter_data_url_spans` | - | 788 | not run | unchanged | none |
| `src/qwenpaw/agents/utils/tool_call_coerce.py` | `rust/tool-call-coerce-rs` | `_coerce_tool_input` | `_coerce_string_fields` | 401 | not run | unchanged | none |
| `src/qwenpaw/channel_protocol/identifiers.py` | `rust/channel-identifiers-rs` | `validate_channel_key`, `validate_digest`, `validate_python_abi`, `validate_platform_tag` | `current_python_abi` | 935 | not run | unchanged | none |
| `src/qwenpaw/config/channel_normalizers.py` | `rust/channel-norm-rs` | `strip_trailing_slash`, `normalize_channel_fields` | `field_normalizer` | 341 | not run | unchanged | none |
| `src/qwenpaw/envs/registry.py` | `rust/env-registry-rs` | `env_key_identity`, `is_internal_env_key`, `is_bootstrap_protected_env_key` | `validate_unique_env_keys`, `validate_env_key`, `validate_env_value`, `is_managed_control_key`, `EnvVarSpec` | 669 | not run | unchanged | none |
| `src/qwenpaw/providers/context_windows.py` | `rust/context-windows-rs` | `known_context_size`, `resolve_context_window` | - | 541 | not run | unchanged | none |
| `src/qwenpaw/providers/model_billing.py` | `rust/model-billing-rs` | `normalize_pricing`, `classify_pricing` | `effective_billing` | 284 | not run | unchanged | none |
| `src/qwenpaw/providers/tool_tag_parser.py` | `rust/tool-tag-parser-rs` | `text_contains_think_tag`, `extract_thinking_from_text`, `text_contains_tool_call_tag` | `parse_tool_calls_from_text`, `TextWithThinking`, `ParsedToolCall`, `TextWithToolCalls` | 753 | not run | unchanged | none |
| `src/qwenpaw/security/tool_guard/safety_checks.py` | `rust/safety-checks-rs` | `classify_destructive_command`, `is_command_catastrophic`, `is_command_destructive`, `is_path_outside_boundary` | - | 1331 | not run | unchanged | none |
| `src/qwenpaw/utils/http.py` | `rust/http-utils-rs` | `probe_host_for_bind_host`, `is_loopback_host`, `is_loopback_url`, `trust_env_for_url` | - | 988 | not run | unchanged | none |
| `src/qwenpaw/utils/json_utils.py` | `rust/json-utils-rs` | `safe_json_loads` | - | 445 | not run | unchanged | none |
| `src/qwenpaw/utils/markdown_cjk.py` | `rust/markdown-cjk-rs` | `normalize_cjk_emphasis` | - | 394 | not run | unchanged | none |
| `src/qwenpaw/utils/media_paths.py` | `rust/media-paths-rs` | `file_url_to_path`, `local_media_path`, `media_basename` | - | 858 | not run | unchanged | none |
| `src/qwenpaw/utils/oauth_callback.py` | `rust/oauth-html-rs` | `oauth_success_html`, `oauth_error_html` | `managed_oauth_callback_url` | 435 | not run | unchanged | none |
| `src/qwenpaw/utils/shell_normalization.py` | `rust/shell-norm-rs` | `normalize_posix_line_continuations` | `shell_execution_path` | 250 | not run | unchanged | none |
| `src/qwenpaw/utils/sqlite_uri.py` | `rust/sqlite-uri-rs` | `sqlite_uri` | - | 255 | not run | unchanged | none |
| `src/qwenpaw/utils/timeout.py` | `rust/timeout-rs` | `parse_positive_timeout_seconds`, `resolve_stream_task_timeout` | - | 531 | not run | unchanged | none |

## Whole app

| Glue | Runs |
| --- | --- |
| `rust/app/src/units/qwenpaw_http.rs` | Rust only |

## Not ported yet

In the order `analyze` suggests.

| Unit | Status | Lines | Exports | Readiness |
| --- | --- | ---: | ---: | ---: |
| `src/qwenpaw/agents/context/visual_compression/` | ready | 91 | 2 | 100 |
| `src/qwenpaw/loop/` | ready | 314 | 11 | 87 |
| `src/qwenpaw/modes/default/` | ready | 125 | 2 | 95 |
| `plugins/memory/openviking/` | ready | 29 | 1 | 100 |
| `plugins/bundle/omp_workflows/` | ready | 27 | 1 | 100 |
| `scripts/github/` | ready | 268 | 5 | 77 |
| `src/qwenpaw/backup/_utils/signing/` | ready | 356 | 7 | 79 |
| `plugins/bundle/cloudpaw/skills/terraform-cli-setup/scripts/` | ready | 186 | 10 | 90 |
| `src/qwenpaw/plugins/templates/hello/` | ready | 82 | 3 | 90 |
| `src/qwenpaw/_compat/` | ready | 218 | 1 | 70 |
| `src/qwenpaw/agents/hooks/` | caution | 89 | 1 | 99 |
| `scripts/channel_isolation/` | caution | 60 | 1 | 100 |
| `src/qwenpaw/security/skill_scanner/analyzers/` | caution | 366 | 4 | 73 |
| `src/qwenpaw/hooks/observability/` | caution | 70 | 2 | 92 |
| `src/qwenpaw/hooks/error/` | caution | 95 | 2 | 89 |
| `plugins/apps/qwenpaw-creator/e2e/pages/` | caution | 129 | 3 | 98 |
| `src/qwenpaw/hooks/cron/` | caution | 117 | 4 | 86 |
| `src/qwenpaw/modes/custom_loop/` | caution | 231 | 4 | 80 |
| `src/qwenpaw/tunnel/` | caution | 338 | 3 | 80 |
| `src/qwenpaw/browser/governance/` | caution | 12 | 1 | 100 |
| `src/qwenpaw/browser/telemetry/` | caution | 15 | 1 | 100 |
| `src/qwenpaw/hooks/session/` | caution | 136 | 2 | 84 |
| `plugins/bundle/computer-use/` | caution | 132 | 1 | 94 |
| `src/qwenpaw/hooks/` | caution | 30 | 1 | 94 |
| `src/qwenpaw/hooks/bootstrap/` | caution | 51 | 1 | 94 |
| `src/qwenpaw/modes/` | ready | 255 | 6 | 62 |
| `src/qwenpaw/plugins/templates/channel/` | caution | 44 | 1 | 93 |
| `e2e/config/` | ready | 190 | 6 | 89 |
| `plugins/bundle/chrome/api/` | blocked | 145 | 7 | 76 |
| `plugins/bundle/cloudpaw/prompts/` | ready | 474 | 0 | 91 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/` | ready | 252 | 5 | 66 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/` | ready | 252 | 5 | 66 |
| `src/qwenpaw/app/chats/repo/` | caution | 387 | 3 | 60 |
| `src/qwenpaw/services/workspace_manager/` | caution | 117 | 2 | 91 |
| `plugins/channel/wecom/qwenpaw_channel_wecom/cards/` | ready | 196 | 6 | 85 |
| `plugins/harness/_shared/` | ready | 45 | 3 | 88 |
| `plugins/middleware-demo/thinking-log-middleware/` | ready | 49 | 2 | 88 |
| `plugins/transcription/local-whisper/` | ready | 65 | 1 | 92 |
| `src/qwenpaw/app/computer_use/` | ready | 251 | 5 | 73 |
| `src/qwenpaw/observability/` | blocked | 201 | 8 | 74 |
| `plugins/apps/qwenpaw-creator/backend/services/validators/` | ready | 217 | 5 | 77 |
| `plugins/memory/adbpg/` | ready | 25 | 1 | 100 |
| `plugins/memory/powercontext/` | ready | 29 | 1 | 100 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/` | caution | 325 | 4 | 77 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/` | caution | 325 | 4 | 77 |
| `src/qwenpaw/agents/skills/pdf-en/scripts/` | ready | 461 | 16 | 61 |
| `src/qwenpaw/agents/skills/pdf-zh/scripts/` | ready | 461 | 16 | 61 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/` | caution | 325 | 4 | 77 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/` | caution | 325 | 4 | 77 |
| `src/qwenpaw/browser/runtime/observation/` | caution | 236 | 1 | 78 |
| `src/qwenpaw/providers/services/` | ready | 140 | 14 | 72 |
| `plugins/apps/qwenpaw-data/docker/seed/` | ready | 228 | 6 | 79 |
| `plugins/bundle/chrome/transport/` | ready | 17 | 2 | 100 |
| `src/qwenpaw/agent_stats/` | caution | 507 | 6 | 55 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/` | caution | 325 | 4 | 75 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/` | caution | 325 | 4 | 75 |
| `src/qwenpaw/app/app_services/` | ready | 262 | 3 | 69 |
| `plugins/apps/qwenpaw-creator/backend/services/project_files/prompts/` | ready | 13 | 1 | 100 |
| `plugins/apps/qwenpaw-creator/e2e/utils/` | ready | 376 | 6 | 81 |
| `plugins/hub/aliyun-hub/` | ready | 10 | 1 | 100 |
| `plugins/hub/clawhub-hub/` | ready | 10 | 1 | 100 |
| `plugins/hub/modelscope-hub/` | ready | 10 | 1 | 100 |
| `plugins/hub/qwenpaw-hub/` | ready | 10 | 1 | 100 |
| `scripts/model_catalog/` | ready | 219 | 5 | 65 |
| `scripts/startup_profile/` | ready | 432 | 7 | 66 |
| `src/qwenpaw/agents/tools/websearch/` | ready | 431 | 10 | 64 |
| `src/qwenpaw/browser/control_link/injected/` | caution | 11 | 1 | 99 |
| `src/qwenpaw/hooks/skill_env/` | caution | 45 | 2 | 92 |
| `plugins/` | ready | 1 | 0 | 100 |
| `plugins/apps/qwenpaw-creator/` | ready | 1 | 0 | 100 |
| `plugins/apps/qwenpaw-creator/backend/services/workspace/` | ready | 370 | 7 | 77 |
| `plugins/apps/qwenpaw-creator/backend/vendor/` | ready | 1 | 0 | 100 |
| `plugins/apps/qwenpaw-creator/e2e/` | ready | 7 | 0 | 99 |
| `plugins/apps/qwenpaw-data/` | ready | 1 | 0 | 100 |
| `plugins/bundle/cloudpaw/modules/` | ready | 1 | 0 | 100 |
| `plugins/memory/` | ready | 1 | 0 | 100 |
| `plugins/middleware-demo/tracing-middleware/` | ready | 58 | 2 | 79 |
| `plugins/protocol/` | ready | 1 | 0 | 100 |
| `plugins/provider/` | ready | 1 | 0 | 100 |
| `src/qwenpaw/agents/skills/` | ready | 1 | 0 | 100 |
| `src/qwenpaw/app/crons/repo/` | caution | 352 | 4 | 55 |
| `src/qwenpaw/drivers/handlers/` | ready | 1 | 0 | 100 |
| `src/qwenpaw/hooks/request_setup/` | caution | 502 | 5 | 64 |
| `src/qwenpaw/runtime/commands/` | ready | 230 | 8 | 65 |
| `plugins/bundle/omp_workflows/ralph/` | ready | 293 | 4 | 74 |
| `src/qwenpaw/memory/` | blocked | 401 | 3 | 57 |
| `src/qwenpaw/providers/oauth/` | ready | 580 | 11 | 58 |
| `plugins/bundle/qwenpaw-openui/` | ready | 57 | 2 | 82 |
| `plugins/channel/qq/qwenpaw_channel_qq/cards/` | ready | 247 | 9 | 73 |
| `plugins/channel/telegram/qwenpaw_channel_telegram/cards/` | ready | 198 | 9 | 72 |
| `plugins/bundle/omp_workflows/ultrawork/` | ready | 235 | 3 | 75 |
| `plugins/memory/adbpg/backend/` | caution | 503 | 5 | 53 |
| `plugins/bundle/omp_workflows/ultraqa/` | ready | 293 | 3 | 68 |
| `src/qwenpaw/agents/context/visual_compression/rendering/` | ready | 794 | 10 | 50 |
| `plugins/apps/qwenpaw-data/scripts/` | ready | 260 | 12 | 57 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/helpers/` | caution | 357 | 11 | 44 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/helpers/` | caution | 357 | 11 | 44 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/helpers/` | caution | 357 | 11 | 44 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/helpers/` | caution | 357 | 11 | 44 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/helpers/` | caution | 357 | 11 | 44 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/helpers/` | caution | 357 | 11 | 44 |
| `src/qwenpaw/market/` | caution | 544 | 14 | 45 |
| `src/qwenpaw/browser/` | ready | 343 | 14 | 54 |
| `e2e/utils/` | ready | 602 | 20 | 66 |
| `plugins/apps/qwenpaw-creator/backend/domain/` | ready | 348 | 30 | 65 |
| `plugins/apps/qwenpaw-creator/backend/services/file_agent_runtime/prompts/` | ready | 581 | 9 | 63 |
| `plugins/tool/gpt-image2/` | ready | 556 | 3 | 67 |
| `plugins/bundle/omp_workflows/autopilot/` | ready | 461 | 4 | 63 |
| `src/qwenpaw/agents/skills/docx-en/scripts/` | ready | 647 | 5 | 54 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/` | ready | 647 | 5 | 54 |
| `src/qwenpaw/backup/` | caution | 609 | 5 | 53 |
| `src/qwenpaw/user_assets/` | blocked | 180 | 3 | 58 |
| `plugins/bundle/omp_workflows/team/` | ready | 426 | 4 | 59 |
| `src/qwenpaw/agents/context/visual_compression/runtime/` | caution | 503 | 11 | 35 |
| `e2e/mocks/` | ready | 922 | 14 | 68 |
| `plugins/apps/qwenpaw-creator/backend/` | blocked | 645 | 2 | 47 |
| `plugins/bundle/chrome/assets/scripts/` | caution | 591 | 23 | 35 |
| `plugins/bundle/chrome/` | caution | 878 | 13 | 44 |
| `src/qwenpaw/app/channels/console/` | caution | 779 | 1 | 42 |
| `src/qwenpaw/backup/_utils/` | caution | 850 | 26 | 41 |
| `src/qwenpaw/browser/control_link/playwright/` | caution | 896 | 3 | 42 |
| `src/qwenpaw/modes/goal/` | caution | 928 | 13 | 46 |
| `plugins/bundle/cloudpaw/modules/a2a/` | caution | 580 | 12 | 45 |
| `src/qwenpaw/cli/tui/transport/` | caution | 640 | 2 | 41 |
| `src/qwenpaw/security/skill_scanner/` | caution | 1185 | 21 | 36 |
| `plugins/apps/qwenpaw-creator/scripts/` | caution | 835 | 8 | 44 |
| `plugins/channel/mqtt/qwenpaw_channel_mqtt/` | caution | 489 | 3 | 43 |
| `plugins/tool/qwen-image/` | ready | 716 | 3 | 54 |
| `plugins/tool/wan27/` | ready | 936 | 4 | 54 |
| `src/qwenpaw/agents/memory/proactive/` | caution | 1047 | 15 | 32 |
| `src/qwenpaw/app/approvals/` | caution | 781 | 9 | 33 |
| `src/qwenpaw/browser/sdk/` | caution | 963 | 37 | 33 |
| `plugins/bundle/omp_workflows/shared/` | caution | 715 | 18 | 46 |
| `src/qwenpaw/tauri/` | blocked | 603 | 5 | 32 |
| `plugins/bundle/cloudpaw/routers/` | blocked | 593 | 17 | 33 |
| `plugins/memory/powercontext/backend/` | caution | 863 | 12 | 28 |
| `src/qwenpaw/drivers/credentials/` | caution | 819 | 18 | 26 |
| `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/` | caution | 1043 | 21 | 43 |
| `src/qwenpaw/agents/context/` | caution | 689 | 13 | 20 |
| `src/qwenpaw/market/providers/` | blocked | 742 | 8 | 21 |
| `plugins/apps/qwenpaw-creator/backend/scripts/` | caution | 1274 | 11 | 32 |
| `plugins/bundle/computer-use/computer_use/transport/` | caution | 907 | 3 | 38 |
| `src/qwenpaw/agents/context/visual_compression/pipeline/` | caution | 917 | 24 | 10 |
| `plugins/channel/imessage/qwenpaw_channel_imessage/` | caution | 710 | 7 | 31 |
| `src/qwenpaw/backup/_ops/` | caution | 1656 | 21 | 14 |
| `src/qwenpaw/providers/adapters/` | caution | 837 | 17 | 14 |
| `plugins/apps/qwenpaw-creator/backend/schemas/` | caution | 1306 | 93 | 35 |
| `plugins/memory/openviking/backend/` | blocked | 855 | 11 | 21 |
| `scripts/verify/` | caution | 1153 | 15 | 33 |
| `src/qwenpaw/browser/control_link/cdp/` | blocked | 916 | 7 | 27 |
| `src/qwenpaw/browser/runtime/` | caution | 1006 | 24 | 17 |
| `src/qwenpaw/drivers/adapters/` | caution | 1548 | 32 | 3 |
| `plugins/bundle/cloudpaw/` | caution | 1775 | 10 | 10 |
| `scripts/` | caution | 3907 | 45 | 0 |
| `scripts/pack/` | caution | 2346 | 35 | 0 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/validators/` | caution | 1717 | 4 | 0 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/` | caution | 1717 | 4 | 0 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/` | caution | 792 | 23 | 13 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/` | caution | 1717 | 4 | 0 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/` | caution | 792 | 23 | 13 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/` | caution | 1717 | 4 | 0 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/` | caution | 1717 | 4 | 0 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/` | caution | 1717 | 4 | 0 |
| `src/qwenpaw/browser/control_link/` | caution | 1469 | 11 | 0 |
| `plugins/harness/codex/` | blocked | 2060 | 15 | 0 |
| `plugins/harness/qoder/` | caution | 1482 | 16 | 3 |
| `scripts/pack-tauri/` | caution | 1136 | 12 | 10 |
| `src/qwenpaw/agents/context/scroll/` | caution | 8994 | 44 | 0 |
| `src/qwenpaw/app/mail/` | caution | 3573 | 26 | 0 |
| `src/qwenpaw/drivers/` | caution | 2838 | 65 | 0 |
| `src/qwenpaw/modes/mission/` | caution | 1747 | 25 | 9 |
| `src/qwenpaw/plugins/execution/` | blocked | 7130 | 62 | 0 |
| `src/qwenpaw/portability/` | caution | 6746 | 75 | 0 |
| `src/qwenpaw/portability/providers/` | caution | 5546 | 55 | 0 |
| `src/qwenpaw/security/tool_guard/guardians/` | caution | 1631 | 9 | 0 |
| `packages/qwenpawmail-mcp/src/qwenpawmail_mcp/` | caution | 3561 | 46 | 0 |
| `plugins/apps/agent-kanban/backend/` | blocked | 1044 | 16 | 13 |
| `src/qwenpaw/app/` | blocked | 12336 | 163 | 0 |
| `src/qwenpaw/app/channels/` | blocked | 12587 | 64 | 0 |
| `src/qwenpaw/hub/model_service/` | blocked | 2289 | 33 | 0 |
| `src/qwenpaw/modes/coding/` | blocked | 905 | 7 | 0 |
| `src/qwenpaw/plugins/` | blocked | 46183 | 624 | 0 |
| `src/qwenpaw/runtime/` | caution | 6690 | 48 | 0 |
| `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/video_memory/` | caution | 2124 | 28 | 0 |
| `plugins/channel/mattermost/qwenpaw_channel_mattermost/` | caution | 880 | 3 | 12 |
| `src/qwenpaw/agents/` | caution | 9601 | 54 | 0 |
| `src/qwenpaw/agents/acp/` | blocked | 4035 | 27 | 0 |
| `src/qwenpaw/agents/skill_system/` | caution | 7573 | 98 | 0 |
| `src/qwenpaw/checkpoints/` | caution | 4391 | 39 | 0 |
| `src/qwenpaw/cli/` | blocked | 13639 | 173 | 0 |
| `src/qwenpaw/cli/tui/widgets/` | caution | 1694 | 23 | 0 |
| `src/qwenpaw/governance/` | caution | 4527 | 27 | 0 |
| `src/qwenpaw/pawapp/` | blocked | 3126 | 27 | 0 |
| `src/qwenpaw/security/` | caution | 935 | 10 | 0 |
| `src/qwenpaw/services/` | blocked | 2144 | 52 | 0 |
| `src/qwenpaw/agents/skills/make-skill-en/scripts/` | caution | 1362 | 20 | 13 |
| `src/qwenpaw/agents/skills/make-skill-zh/scripts/` | caution | 1362 | 20 | 13 |
| `src/qwenpaw/app/chats/` | blocked | 14002 | 130 | 0 |
| `src/qwenpaw/app/mcp/` | blocked | 2083 | 41 | 0 |
| `src/qwenpaw/app/routers/` | blocked | 20424 | 617 | 0 |
| `src/qwenpaw/app/workspace/` | caution | 2471 | 15 | 0 |
| `src/qwenpaw/browser/control_link/chrome/` | blocked | 2067 | 35 | 0 |
| `src/qwenpaw/browser/execution/` | blocked | 2019 | 36 | 0 |
| `src/qwenpaw/cli/tui/` | caution | 2039 | 36 | 0 |
| `src/qwenpaw/hub/` | blocked | 8326 | 92 | 0 |
| `src/qwenpaw/modes/advisor/` | caution | 2211 | 20 | 0 |
| `src/qwenpaw/runtime/backends/` | caution | 1630 | 6 | 0 |
| `src/qwenpaw/runtime/commands/control/` | caution | 1691 | 15 | 0 |
| `src/qwenpaw/token_usage/` | caution | 1351 | 29 | 1 |
| `src/qwenpaw/tool_calls/` | caution | 1596 | 18 | 0 |
| `plugins/apps/qwenpaw-creator/backend/models/video_backends/` | caution | 1462 | 18 | 13 |
| `src/qwenpaw/` | caution | 1872 | 78 | 0 |
| `src/qwenpaw/agents/memory/` | caution | 3886 | 40 | 0 |
| `src/qwenpaw/app/crons/` | blocked | 2426 | 34 | 0 |
| `src/qwenpaw/loop/gates/` | caution | 1809 | 26 | 0 |
| `src/qwenpaw/remote_access/` | caution | 2166 | 28 | 0 |
| `src/qwenpaw/sandbox/` | caution | 8508 | 32 | 0 |
| `plugins/bundle/cloudpaw/tools/` | caution | 1253 | 7 | 7 |
| `plugins/channel/azure_bot/qwenpaw_channel_azure_bot/` | caution | 1272 | 8 | 6 |
| `plugins/apps/qwenpaw-creator/backend/services/web_grounding/` | caution | 3300 | 27 | 0 |
| `plugins/apps/qwenpaw-creator/backend/utils/` | blocked | 846 | 30 | 8 |
| `plugins/apps/qwenpaw-data/backend/bridge/` | caution | 1282 | 20 | 3 |
| `plugins/channel/discord/qwenpaw_channel_discord/` | caution | 955 | 8 | 5 |
| `scripts/review-bot/` | caution | 1465 | 13 | 10 |
| `plugins/apps/qwenpaw-creator/backend/services/run_review/` | caution | 4013 | 53 | 0 |
| `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/renderers/` | blocked | 1636 | 19 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/observability/` | caution | 1373 | 23 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/project_files/` | caution | 20621 | 229 | 0 |
| `plugins/channel/xiaoyi/qwenpaw_channel_xiaoyi/` | caution | 1661 | 13 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/file_agent_runtime/` | caution | 20994 | 106 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/media/` | caution | 4448 | 48 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/render_review/` | caution | 2776 | 22 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/run_review/objective/` | caution | 1571 | 24 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/web_grounding/providers/` | caution | 1686 | 18 | 0 |
| `plugins/channel/feishu/qwenpaw_channel_feishu/` | caution | 3331 | 21 | 0 |
| `plugins/channel/sip/qwenpaw_channel_sip/` | caution | 2324 | 19 | 0 |
| `plugins/channel/telegram/qwenpaw_channel_telegram/` | caution | 1874 | 6 | 0 |
| `plugins/channel/wecom/qwenpaw_channel_wecom/` | caution | 2485 | 9 | 0 |
| `plugins/apps/qwenpaw-creator/backend/api/` | blocked | 12314 | 83 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/` | caution | 3987 | 44 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/media_files/` | caution | 32082 | 233 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/source_analysis/` | caution | 2877 | 14 | 0 |
| `plugins/apps/qwenpaw-data/backend/` | blocked | 2474 | 44 | 0 |
| `plugins/channel/onebot/qwenpaw_channel_onebot/` | caution | 2227 | 7 | 0 |
| `plugins/channel/qq/qwenpaw_channel_qq/` | caution | 2715 | 8 | 0 |
| `plugins/channel/slack/qwenpaw_channel_slack/` | caution | 2399 | 14 | 0 |
| `plugins/channel/wechat/qwenpaw_channel_wechat/` | caution | 1722 | 11 | 0 |
| `plugins/channel/yuanbao/qwenpaw_channel_yuanbao/` | caution | 2889 | 35 | 0 |
| `plugins/protocol/mcp/` | caution | 2877 | 22 | 0 |
| `plugins/provider/local-llamacpp/` | caution | 3775 | 54 | 0 |
| `plugins/apps/qwenpaw-creator/backend/models/` | caution | 10348 | 226 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/media_files/live_operation/` | blocked | 2973 | 34 | 0 |
| `plugins/apps/qwenpaw-creator/backend/services/runtime_files/` | caution | 10447 | 148 | 0 |
| `plugins/bundle/computer-use/computer_use/` | blocked | 1692 | 26 | 0 |
| `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/` | blocked | 1438 | 61 | 0 |
| `plugins/channel/matrix/qwenpaw_channel_matrix/` | caution | 3585 | 6 | 0 |
| `plugins/channel/voice/qwenpaw_channel_voice/` | caution | 1962 | 12 | 0 |
| `e2e/pages/` | caution | 7426 | 25 | 0 |
| `plugins/apps/qwenpaw-creator/backend/models/image/` | caution | 3483 | 30 | 0 |
| `plugins/bundle/qwenpaw-pet/` | blocked | 1531 | 20 | 0 |
| `plugins/channel/dingtalk/qwenpaw_channel_dingtalk/` | caution | 4983 | 25 | 0 |
| `src/qwenpaw/agents/tools/deprecated_browser/` | caution | 5384 | 4 | 0 |

37 of these units have no port on purpose (37 blocked, 0 kept in the original), so 225 units are left to port:

- `plugins/bundle/chrome/api/`: blocked, `fastapi` has no Rust equivalent
- `src/qwenpaw/observability/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/memory/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/user_assets/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent
- `plugins/apps/qwenpaw-creator/backend/`: blocked, `fastapi` has no Rust equivalent
- `src/qwenpaw/tauri/`: blocked, `uvicorn` has no Rust equivalent
- `plugins/bundle/cloudpaw/routers/`: blocked, `fastapi` has no Rust equivalent
- `src/qwenpaw/market/providers/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `plugins/memory/openviking/backend/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/browser/control_link/cdp/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `plugins/harness/codex/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/plugins/execution/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `plugins/apps/agent-kanban/backend/`: blocked, `fastapi` has no Rust equivalent
- `src/qwenpaw/app/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent
- `src/qwenpaw/app/channels/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent; Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/hub/model_service/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent; `uvicorn` has no Rust equivalent
- `src/qwenpaw/modes/coding/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/plugins/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent; Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/agents/acp/`: blocked, `fastapi` has no Rust equivalent; Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/cli/`: blocked, `fastapi` has no Rust equivalent; `uvicorn` has no Rust equivalent; Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/pawapp/`: blocked, `fastapi` has no Rust equivalent
- `src/qwenpaw/services/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/app/chats/`: blocked, `fastapi` has no Rust equivalent; Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/app/mcp/`: blocked, `fastapi` has no Rust equivalent
- `src/qwenpaw/app/routers/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent
- `src/qwenpaw/browser/control_link/chrome/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent
- `src/qwenpaw/browser/execution/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/hub/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent; `uvicorn` has no Rust equivalent; Uses dynamic code (eval, code built at runtime or computed imports)
- `src/qwenpaw/app/crons/`: blocked, `fastapi` has no Rust equivalent
- `plugins/apps/qwenpaw-creator/backend/utils/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/renderers/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `plugins/apps/qwenpaw-creator/backend/api/`: blocked, `fastapi` has no Rust equivalent; `starlette` has no Rust equivalent
- `plugins/apps/qwenpaw-data/backend/`: blocked, `fastapi` has no Rust equivalent; Uses dynamic code (eval, code built at runtime or computed imports)
- `plugins/apps/qwenpaw-creator/backend/services/media_files/live_operation/`: blocked, Uses dynamic code (eval, code built at runtime or computed imports)
- `plugins/bundle/computer-use/computer_use/`: blocked, `fastapi` has no Rust equivalent
- `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/`: blocked, `fastapi` has no Rust equivalent; `uvicorn` has no Rust equivalent
- `plugins/bundle/qwenpaw-pet/`: blocked, `fastapi` has no Rust equivalent

Regenerate with `rust-anything map /home/antigravity/nguyenthanhthe/QwenPaw --write`. Commit this file: when the original changes upstream, the next map marks every port whose recording it outdated.

# Rust migration plan: QwenPaw (Python)

2 packages, 1983 source files (612048 lines), 1273 test files, 0 UI files, grouped into 270 units.

| Ready | Caution | Blocked | Keep in source language |
| ---: | ---: | ---: | ---: |
| 74 | 156 | 40 | 0 |

## Start here

Best first ports: safe to port (readiness) and worth porting (loops and string work, tests, size).

| # | Unit | Lines | Priority | Readiness | Tests | Bridge | Main risks |
| ---: | --- | ---: | ---: | ---: | ---: | --- | --- |
| 1 | `src/qwenpaw/agents/context/visual_compression/` | 91 | 75 | 100 | 3 | PyO3 | Exceptions (1) |
| 2 | `src/qwenpaw/loop/` | 314 | 74 | 87 | 2 | PyO3 | Class inheritance (8); Exceptions (7); Number semantics (6) |
| 3 | `src/qwenpaw/modes/default/` | 125 | 73 | 95 | 2 | PyO3 | Async and promises (2); Dynamic typing (1); Class inheritance (1) |
| 4 | `plugins/memory/openviking/` | 29 | 69 | 100 | 1 | PyO3 | Exceptions (1) |
| 5 | `plugins/bundle/omp_workflows/` | 27 | 68 | 100 | 0 | PyO3 | Dynamic typing (1) |
| 6 | `scripts/github/` | 268 | 68 | 77 | 2 | PyO3 | Regex features the `regex` crate lacks (2); Hash iteration order (2); Regexes built at runtime (1) |
| 7 | `src/qwenpaw/backup/_utils/signing/` | 356 | 67 | 79 | 3 | PyO3 | Hash iteration order (5); Dynamic typing (1); State outside the arguments (globals, environment) (1) |
| 8 | `plugins/bundle/cloudpaw/skills/terraform-cli-setup/scripts/` | 186 | 65 | 90 | 0 | PyO3 | Regex features the `regex` crate lacks (1); State outside the arguments (globals, environment) (1); Exceptions (4) |
| 9 | `src/qwenpaw/plugins/templates/hello/` | 82 | 65 | 90 | 0 | PyO3 | Async and promises (12); Dynamic typing (3) |
| 10 | `src/qwenpaw/_compat/` | 218 | 64 | 70 | 1 | PyO3 | Hash iteration order (3); Runtime changes to code (3); Dynamic typing (17) |

### `src/qwenpaw/agents/context/visual_compression/`

91 lines in 2 files, wave 0, priority 75, readiness 100, bridge **PyO3**.

- Leaf: imports no other unit.
- 3 test files import it directly.
- Exceptions x1: `src/qwenpaw/agents/context/visual_compression/config.py:74`

### `src/qwenpaw/loop/`

314 lines in 3 files, wave 2, priority 74, readiness 87, bridge **PyO3**.

- Import cycle with src/qwenpaw/agents/tools/websearch/, src/qwenpaw/agents/tools/deprecated_browser/, src/qwenpaw/browser/telemetry/, src/qwenpaw/cli/tui/widgets/, src/qwenpaw/cli/tui/transport/, src/qwenpaw/cli/tui/, src/qwenpaw/providers/services/, src/qwenpaw/security/skill_scanner/analyzers/, src/qwenpaw/security/skill_scanner/, src/qwenpaw/portability/providers/, src/qwenpaw/portability/, src/qwenpaw/market/providers/, src/qwenpaw/market/, src/qwenpaw/remote_access/, src/qwenpaw/hub/, src/qwenpaw/hub/model_service/, src/qwenpaw/envs/, src/qwenpaw/backup/_utils/signing/, src/qwenpaw/backup/_utils/, src/qwenpaw/backup/_ops/, src/qwenpaw/backup/, src/qwenpaw/agent_stats/, src/qwenpaw/app/routers/, src/qwenpaw/plugins/execution/, src/qwenpaw/channel_protocol/, src/qwenpaw/runtime/commands/control/, src/qwenpaw/runtime/commands/, src/qwenpaw/runtime/backends/, src/qwenpaw/modes/default/, src/qwenpaw/modes/custom_loop/, src/qwenpaw/sandbox/, src/qwenpaw/modes/coding/, src/qwenpaw/modes/goal/, src/qwenpaw/modes/advisor/, src/qwenpaw/memory/, src/qwenpaw/hooks/skill_env/, src/qwenpaw/hooks/session/, src/qwenpaw/services/, src/qwenpaw/modes/, src/qwenpaw/loop/gates/, src/qwenpaw/modes/mission/, src/qwenpaw/hooks/request_setup/, src/qwenpaw/hooks/observability/, src/qwenpaw/tool_calls/, src/qwenpaw/hooks/error/, src/qwenpaw/token_usage/, src/qwenpaw/hooks/cron/, src/qwenpaw/hooks/bootstrap/, src/qwenpaw/hooks/, src/qwenpaw/checkpoints/, src/qwenpaw/browser/control_link/playwright/, src/qwenpaw/browser/execution/, src/qwenpaw/pawapp/, src/qwenpaw/drivers/adapters/, src/qwenpaw/security/tool_guard/guardians/, src/qwenpaw/security/tool_guard/, src/qwenpaw/drivers/credentials/, src/qwenpaw/drivers/, src/qwenpaw/app/mcp/, src/qwenpaw/app/mail/, src/qwenpaw/app/workspace/, src/qwenpaw/app/chats/repo/, src/qwenpaw/app/chats/, src/qwenpaw/agents/context/visual_compression/pipeline/, src/qwenpaw/agents/context/visual_compression/runtime/, src/qwenpaw/runtime/, src/qwenpaw/app/app_services/, src/qwenpaw/plugins/, src/qwenpaw/governance/, src/qwenpaw/security/, src/qwenpaw/providers/oauth/, src/qwenpaw/observability/, src/qwenpaw/providers/, src/qwenpaw/app/crons/repo/, src/qwenpaw/app/crons/, src/qwenpaw/cli/, src/qwenpaw/tauri/, src/qwenpaw/browser/sdk/, src/qwenpaw/browser/runtime/observation/, src/qwenpaw/browser/runtime/, src/qwenpaw/browser/control_link/cdp/, src/qwenpaw/browser/control_link/, src/qwenpaw/browser/control_link/chrome/, src/qwenpaw/browser/, src/qwenpaw/app/channels/, src/qwenpaw/agents/utils/, src/qwenpaw/agents/skill_system/, src/qwenpaw/app/, src/qwenpaw/agents/acp/, src/qwenpaw/agents/tools/, src/qwenpaw/agents/memory/proactive/, src/qwenpaw/agents/memory/, src/qwenpaw/agents/, src/qwenpaw/agents/context/, src/qwenpaw/agents/context/scroll/, src/qwenpaw/config/, src/qwenpaw/utils/, src/qwenpaw/_compat/, src/qwenpaw/, src/qwenpaw/app/approvals/: port them together.
- Imports `src/qwenpaw/config/`, `src/qwenpaw/loop/gates/`: port them first, or port them together.
- 2 test files import it directly.
- Class inheritance x8: `src/qwenpaw/loop/catalog.py:19`, `src/qwenpaw/loop/catalog.py:25`, `src/qwenpaw/loop/catalog.py:31`
- Exceptions x7: `src/qwenpaw/loop/catalog.py:58`, `src/qwenpaw/loop/catalog.py:78`, `src/qwenpaw/loop/catalog.py:80`
- Number semantics x6: `src/qwenpaw/loop/catalog.py:44`, `src/qwenpaw/loop/catalog.py:45`, `src/qwenpaw/loop/catalog.py:46`

### `src/qwenpaw/modes/default/`

125 lines in 2 files, wave 2, priority 73, readiness 95, bridge **PyO3**.

- Import cycle with src/qwenpaw/agents/tools/websearch/, src/qwenpaw/agents/tools/deprecated_browser/, src/qwenpaw/browser/telemetry/, src/qwenpaw/cli/tui/widgets/, src/qwenpaw/cli/tui/transport/, src/qwenpaw/cli/tui/, src/qwenpaw/providers/services/, src/qwenpaw/security/skill_scanner/analyzers/, src/qwenpaw/security/skill_scanner/, src/qwenpaw/portability/providers/, src/qwenpaw/portability/, src/qwenpaw/market/providers/, src/qwenpaw/market/, src/qwenpaw/remote_access/, src/qwenpaw/hub/, src/qwenpaw/hub/model_service/, src/qwenpaw/envs/, src/qwenpaw/backup/_utils/signing/, src/qwenpaw/backup/_utils/, src/qwenpaw/backup/_ops/, src/qwenpaw/backup/, src/qwenpaw/agent_stats/, src/qwenpaw/app/routers/, src/qwenpaw/plugins/execution/, src/qwenpaw/channel_protocol/, src/qwenpaw/runtime/commands/control/, src/qwenpaw/runtime/commands/, src/qwenpaw/runtime/backends/, src/qwenpaw/loop/, src/qwenpaw/modes/custom_loop/, src/qwenpaw/sandbox/, src/qwenpaw/modes/coding/, src/qwenpaw/modes/goal/, src/qwenpaw/modes/advisor/, src/qwenpaw/memory/, src/qwenpaw/hooks/skill_env/, src/qwenpaw/hooks/session/, src/qwenpaw/services/, src/qwenpaw/modes/, src/qwenpaw/loop/gates/, src/qwenpaw/modes/mission/, src/qwenpaw/hooks/request_setup/, src/qwenpaw/hooks/observability/, src/qwenpaw/tool_calls/, src/qwenpaw/hooks/error/, src/qwenpaw/token_usage/, src/qwenpaw/hooks/cron/, src/qwenpaw/hooks/bootstrap/, src/qwenpaw/hooks/, src/qwenpaw/checkpoints/, src/qwenpaw/browser/control_link/playwright/, src/qwenpaw/browser/execution/, src/qwenpaw/pawapp/, src/qwenpaw/drivers/adapters/, src/qwenpaw/security/tool_guard/guardians/, src/qwenpaw/security/tool_guard/, src/qwenpaw/drivers/credentials/, src/qwenpaw/drivers/, src/qwenpaw/app/mcp/, src/qwenpaw/app/mail/, src/qwenpaw/app/workspace/, src/qwenpaw/app/chats/repo/, src/qwenpaw/app/chats/, src/qwenpaw/agents/context/visual_compression/pipeline/, src/qwenpaw/agents/context/visual_compression/runtime/, src/qwenpaw/runtime/, src/qwenpaw/app/app_services/, src/qwenpaw/plugins/, src/qwenpaw/governance/, src/qwenpaw/security/, src/qwenpaw/providers/oauth/, src/qwenpaw/observability/, src/qwenpaw/providers/, src/qwenpaw/app/crons/repo/, src/qwenpaw/app/crons/, src/qwenpaw/cli/, src/qwenpaw/tauri/, src/qwenpaw/browser/sdk/, src/qwenpaw/browser/runtime/observation/, src/qwenpaw/browser/runtime/, src/qwenpaw/browser/control_link/cdp/, src/qwenpaw/browser/control_link/, src/qwenpaw/browser/control_link/chrome/, src/qwenpaw/browser/, src/qwenpaw/app/channels/, src/qwenpaw/agents/utils/, src/qwenpaw/agents/skill_system/, src/qwenpaw/app/, src/qwenpaw/agents/acp/, src/qwenpaw/agents/tools/, src/qwenpaw/agents/memory/proactive/, src/qwenpaw/agents/memory/, src/qwenpaw/agents/, src/qwenpaw/agents/context/, src/qwenpaw/agents/context/scroll/, src/qwenpaw/config/, src/qwenpaw/utils/, src/qwenpaw/_compat/, src/qwenpaw/, src/qwenpaw/app/approvals/: port them together.
- Imports `src/qwenpaw/config/`, `src/qwenpaw/loop/gates/`, `src/qwenpaw/modes/`, `src/qwenpaw/runtime/`: port them first, or port them together.
- 2 test files import it directly.
- Async and promises x2: `src/qwenpaw/modes/default/mode.py:74`, `src/qwenpaw/modes/default/mode.py:83`
- Dynamic typing x1: `src/qwenpaw/modes/default/mode.py:96`
- Class inheritance x1: `src/qwenpaw/modes/default/mode.py:37`
- Number semantics x2: `src/qwenpaw/modes/default/mode.py:42`, `src/qwenpaw/modes/default/mode.py:54`

### `plugins/memory/openviking/`

29 lines in 2 files, wave 4, priority 69, readiness 100, bridge **PyO3**.

- 1 import uses aliases or virtual modules and was not followed.
- Imports `plugins/memory/openviking/backend/`, `src/qwenpaw/plugins/`: port them first, or port them together.
- 1 test file imports it directly.
- Exceptions x1: `plugins/memory/openviking/plugin.py:4`

### `plugins/bundle/omp_workflows/`

27 lines in 2 files, wave 5, priority 68, readiness 100, bridge **PyO3**.

- Imports `plugins/bundle/omp_workflows/autopilot/`, `plugins/bundle/omp_workflows/ralph/`, `plugins/bundle/omp_workflows/team/`, `plugins/bundle/omp_workflows/ultraqa/`, `plugins/bundle/omp_workflows/ultrawork/`: port them first, or port them together.
- Dynamic typing x1: `plugins/bundle/omp_workflows/plugin.py:15`

## Order by package

Packages come after the workspace packages they use. Inside a package, port by wave: a unit's imports are in earlier waves.

### 1. qwenpaw (`.`, portable, 1272 test files)

| Wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `plugins/` | ready | 1 | 100 | PyO3 | - |
| 0 | `plugins/apps/qwenpaw-creator/` | ready | 1 | 100 | PyO3 | - |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/project_files/prompts/` | ready | 13 | 100 | PyO3 | Exceptions (1) |
| 0 | `plugins/apps/qwenpaw-creator/backend/vendor/` | ready | 1 | 100 | PyO3 | - |
| 0 | `plugins/apps/qwenpaw-data/` | ready | 1 | 100 | PyO3 | - |
| 0 | `plugins/bundle/chrome/transport/` | ready | 17 | 100 | PyO3 | Number semantics (2) |
| 0 | `plugins/bundle/cloudpaw/modules/` | ready | 1 | 100 | PyO3 | - |
| 0 | `plugins/memory/` | ready | 1 | 100 | PyO3 | - |
| 0 | `plugins/protocol/` | ready | 1 | 100 | PyO3 | - |
| 0 | `plugins/provider/` | ready | 1 | 100 | PyO3 | - |
| 0 | `src/qwenpaw/agents/context/visual_compression/` | ready | 91 | 100 | PyO3 | Exceptions (1) |
| 0 | `src/qwenpaw/agents/skills/` | ready | 1 | 100 | PyO3 | - |
| 0 | `src/qwenpaw/browser/governance/` | caution | 12 | 100 | PyO3 | Class inheritance (1) |
| 0 | `src/qwenpaw/drivers/handlers/` | ready | 1 | 100 | PyO3 | - |
| 0 | `plugins/apps/qwenpaw-creator/e2e/` | ready | 7 | 99 | PyO3 | State outside the arguments (globals, environment) (4) |
| 0 | `src/qwenpaw/browser/control_link/injected/` | caution | 11 | 99 | PyO3 | State outside the arguments (globals, environment) (1); Number semantics (1) |
| 0 | `plugins/apps/qwenpaw-creator/e2e/pages/` | caution | 129 | 98 | PyO3 | Number semantics (4); Exceptions (3) |
| 0 | `plugins/bundle/cloudpaw/prompts/` | ready | 474 | 91 | PyO3 | - |
| 0 | `plugins/bundle/cloudpaw/skills/terraform-cli-setup/scripts/` | ready | 186 | 90 | PyO3 | Regex features the `regex` crate lacks (1); State outside the arguments (globals, environment) (1) |
| 0 | `e2e/config/` | ready | 190 | 89 | PyO3 | State outside the arguments (globals, environment) (15); Exceptions (4) |
| 0 | `plugins/harness/_shared/` | ready | 45 | 88 | PyO3 | Async and promises (16); Dynamic typing (3) |
| 0 | `plugins/channel/wecom/qwenpaw_channel_wecom/cards/` | ready | 196 | 85 | PyO3 | String offsets and slicing (1); Dynamic typing (9) |
| 0 | `plugins/bundle/qwenpaw-openui/` | ready | 57 | 82 | PyO3 | Hash iteration order (1); Dynamic typing (10) |
| 0 | `plugins/apps/qwenpaw-creator/e2e/utils/` | ready | 376 | 81 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 0 | `plugins/apps/qwenpaw-data/docker/seed/` | ready | 228 | 79 | PyO3 | Hash iteration order (1); Dynamic typing (6) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/validators/` | ready | 217 | 77 | PyO3 | Hash iteration order (12); Dynamic typing (1) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/workspace/` | ready | 370 | 77 | PyO3 | String offsets and slicing (1); Generators (2) |
| 0 | `scripts/github/` | ready | 268 | 77 | PyO3 | Regex features the `regex` crate lacks (2); Hash iteration order (2) |
| 0 | `plugins/channel/qq/qwenpaw_channel_qq/cards/` | ready | 247 | 73 | PyO3 | String offsets and slicing (3); Dynamic typing (16) |
| 0 | `src/qwenpaw/app/computer_use/` | ready | 251 | 73 | PyO3 | Hash iteration order (2); State outside the arguments (globals, environment) (8) |
| 0 | `plugins/channel/telegram/qwenpaw_channel_telegram/cards/` | ready | 198 | 72 | PyO3 | String offsets and slicing (4); Dynamic typing (13) |
| 0 | `e2e/mocks/` | ready | 922 | 68 | PyO3 | Dynamic typing (61); Clock and random numbers (1) |
| 0 | `e2e/utils/` | ready | 602 | 66 | PyO3 | String offsets and slicing (1); Dynamic typing (17) |
| 0 | `plugins/apps/qwenpaw-creator/backend/domain/` | ready | 348 | 65 | PyO3 | Hash iteration order (12); Class inheritance (21) |
| 0 | `scripts/model_catalog/` | ready | 219 | 65 | PyO3 | Hash iteration order (5); String offsets and slicing (2) |
| 0 | `src/qwenpaw/agents/skills/pdf-en/scripts/` | ready | 461 | 61 | PyO3 | Hash iteration order (2); Runtime changes to code (1) |
| 0 | `src/qwenpaw/agents/skills/pdf-zh/scripts/` | ready | 461 | 61 | PyO3 | Hash iteration order (2); Runtime changes to code (1) |
| 0 | `src/qwenpaw/user_assets/` | blocked | 180 | 58 | PyO3 | Async and promises (12); Class inheritance (1) |
| 0 | `plugins/apps/qwenpaw-data/scripts/` | ready | 260 | 57 | PyO3 | Hash iteration order (12); String offsets and slicing (2) |
| 0 | `src/qwenpaw/agents/skills/docx-en/scripts/` | ready | 647 | 54 | PyO3 | Hash iteration order (6); String offsets and slicing (1) |
| 0 | `src/qwenpaw/agents/skills/docx-zh/scripts/` | ready | 647 | 54 | PyO3 | Hash iteration order (6); String offsets and slicing (1) |
| 0 | `plugins/bundle/cloudpaw/modules/a2a/` | caution | 580 | 45 | PyO3 | String offsets and slicing (2); Async and promises (47) |
| 0 | `plugins/apps/qwenpaw-creator/scripts/` | caution | 835 | 44 | PyO3 | Hash iteration order (6); String offsets and slicing (2) |
| 0 | `src/qwenpaw/agents/skills/docx-en/scripts/office/helpers/` | caution | 357 | 44 | PyO3 | Regex features the `regex` crate lacks (11); Hash iteration order (7) |
| 0 | `src/qwenpaw/agents/skills/docx-zh/scripts/office/helpers/` | caution | 357 | 44 | PyO3 | Regex features the `regex` crate lacks (11); Hash iteration order (7) |
| 0 | `src/qwenpaw/agents/skills/pptx-en/scripts/office/helpers/` | caution | 357 | 44 | PyO3 | Regex features the `regex` crate lacks (11); Hash iteration order (7) |
| 0 | `src/qwenpaw/agents/skills/pptx-zh/scripts/office/helpers/` | caution | 357 | 44 | PyO3 | Regex features the `regex` crate lacks (11); Hash iteration order (7) |
| 0 | `src/qwenpaw/agents/skills/xlsx-en/scripts/office/helpers/` | caution | 357 | 44 | PyO3 | Regex features the `regex` crate lacks (11); Hash iteration order (7) |
| 0 | `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/helpers/` | caution | 357 | 44 | PyO3 | Regex features the `regex` crate lacks (11); Hash iteration order (7) |
| 0 | `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/` | caution | 1043 | 43 | PyO3 | String offsets and slicing (3); Regexes built at runtime (2) |
| 0 | `plugins/apps/qwenpaw-creator/backend/schemas/` | caution | 1306 | 35 | PyO3 | Hash iteration order (6); Class inheritance (93) |
| 0 | `plugins/bundle/chrome/assets/scripts/` | caution | 591 | 35 | PyO3 | String offsets and slicing (5); Hash iteration order (5) |
| 0 | `scripts/verify/` | caution | 1153 | 33 | PyO3 | String offsets and slicing (10); Dynamic typing (22) |
| 0 | `plugins/apps/qwenpaw-creator/backend/scripts/` | caution | 1274 | 32 | PyO3 | String offsets and slicing (4); Hash iteration order (2) |
| 0 | `src/qwenpaw/providers/adapters/` | caution | 837 | 14 | PyO3 | Hash iteration order (20); String offsets and slicing (2) |
| 0 | `plugins/apps/qwenpaw-creator/backend/models/video_backends/` | caution | 1462 | 13 | PyO3 | String offsets and slicing (12); Hash iteration order (9) |
| 0 | `src/qwenpaw/agents/skills/make-skill-en/scripts/` | caution | 1362 | 13 | PyO3 | Hash iteration order (22); Regex features the `regex` crate lacks (3) |
| 0 | `src/qwenpaw/agents/skills/make-skill-zh/scripts/` | caution | 1362 | 13 | PyO3 | Hash iteration order (22); Regex features the `regex` crate lacks (3) |
| 0 | `src/qwenpaw/agents/skills/pptx-en/scripts/` | caution | 792 | 13 | PyO3 | Regex features the `regex` crate lacks (12); Hash iteration order (9) |
| 0 | `src/qwenpaw/agents/skills/pptx-zh/scripts/` | caution | 792 | 13 | PyO3 | Regex features the `regex` crate lacks (12); Hash iteration order (9) |
| 0 | `scripts/pack-tauri/` | caution | 1136 | 10 | PyO3 | Hash iteration order (28); String offsets and slicing (2) |
| 0 | `plugins/apps/qwenpaw-creator/backend/utils/` | blocked | 846 | 8 | PyO3 | String offsets and slicing (11); Hash iteration order (7) |
| 0 | `plugins/apps/qwenpaw-data/backend/bridge/` | caution | 1282 | 3 | PyO3 | String offsets and slicing (6); Hash iteration order (3) |
| 0 | `e2e/pages/` | caution | 7426 | 0 | PyO3 | String offsets and slicing (40); Regex features the `regex` crate lacks (3) |
| 0 | `plugins/apps/qwenpaw-creator/backend/models/image/` | caution | 3483 | 0 | PyO3 | String offsets and slicing (25); Hash iteration order (17) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/media/` | caution | 4448 | 0 | PyO3 | Hash iteration order (48); String offsets and slicing (12) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/media_files/` | caution | 32082 | 0 | PyO3 | Hash iteration order (178); String offsets and slicing (118) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/observability/` | caution | 1373 | 0 | PyO3 | String offsets and slicing (18); Hash iteration order (10) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/render_review/` | caution | 2776 | 0 | PyO3 | String offsets and slicing (31); Hash iteration order (14) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/run_review/` | caution | 4013 | 0 | PyO3 | String offsets and slicing (31); Hash iteration order (22) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/run_review/objective/` | caution | 1571 | 0 | PyO3 | String offsets and slicing (27); numpy array parameters (24) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/runtime_files/` | caution | 10447 | 0 | PyO3 | Hash iteration order (117); String offsets and slicing (29) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/source_analysis/` | caution | 2877 | 0 | PyO3 | Hash iteration order (34); String offsets and slicing (9) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/web_grounding/` | caution | 3300 | 0 | PyO3 | Hash iteration order (42); String offsets and slicing (21) |
| 0 | `plugins/apps/qwenpaw-creator/backend/services/web_grounding/providers/` | caution | 1686 | 0 | PyO3 | Hash iteration order (5); String offsets and slicing (4) |
| 0 | `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/renderers/` | blocked | 1636 | 0 | PyO3 | String offsets and slicing (12); Hash iteration order (8) |
| 0 | `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/video_memory/` | caution | 2124 | 0 | PyO3 | String offsets and slicing (31); Hash iteration order (13) |
| 0 | `src/qwenpaw/agents/skills/docx-en/scripts/office/validators/` | caution | 1717 | 0 | PyO3 | Hash iteration order (39); String offsets and slicing (23) |
| 0 | `src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/` | caution | 1717 | 0 | PyO3 | Hash iteration order (39); String offsets and slicing (23) |
| 0 | `src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/` | caution | 1717 | 0 | PyO3 | Hash iteration order (39); String offsets and slicing (23) |
| 0 | `src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/` | caution | 1717 | 0 | PyO3 | Hash iteration order (39); String offsets and slicing (23) |
| 0 | `src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/` | caution | 1717 | 0 | PyO3 | Hash iteration order (39); String offsets and slicing (23) |
| 0 | `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/` | caution | 1717 | 0 | PyO3 | Hash iteration order (39); String offsets and slicing (23) |
| 1 | `src/qwenpaw/agents/skills/docx-en/scripts/office/` | caution | 325 | 77 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 1 | `src/qwenpaw/agents/skills/docx-zh/scripts/office/` | caution | 325 | 77 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 1 | `src/qwenpaw/agents/skills/pptx-en/scripts/office/` | caution | 325 | 77 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 1 | `src/qwenpaw/agents/skills/pptx-zh/scripts/office/` | caution | 325 | 77 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 1 | `src/qwenpaw/agents/skills/xlsx-en/scripts/office/` | caution | 325 | 75 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 1 | `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/` | caution | 325 | 75 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 1 | `src/qwenpaw/agents/context/visual_compression/rendering/` | ready | 794 | 50 | PyO3 | String offsets and slicing (11); Hash iteration order (2) |
| 1 | `plugins/apps/qwenpaw-creator/backend/services/project_files/` | caution | 20621 | 0 | PyO3 | Hash iteration order (141); String offsets and slicing (76) |
| 2 | `src/qwenpaw/browser/telemetry/` | caution | 15 | 100 | PyO3 | - |
| 2 | `src/qwenpaw/modes/default/` | ready | 125 | 95 | PyO3 | Async and promises (2); Dynamic typing (1) |
| 2 | `src/qwenpaw/hooks/` | caution | 30 | 94 | PyO3 | Class inheritance (1) |
| 2 | `src/qwenpaw/hooks/bootstrap/` | caution | 51 | 94 | PyO3 | Dynamic typing (1); Async and promises (1) |
| 2 | `src/qwenpaw/hooks/observability/` | caution | 70 | 92 | PyO3 | Async and promises (6); Dynamic typing (3) |
| 2 | `src/qwenpaw/hooks/skill_env/` | caution | 45 | 92 | PyO3 | Async and promises (2); Class inheritance (2) |
| 2 | `src/qwenpaw/hooks/error/` | caution | 95 | 89 | PyO3 | Dynamic typing (9); Async and promises (4) |
| 2 | `src/qwenpaw/loop/` | ready | 314 | 87 | PyO3 | Class inheritance (8); Exceptions (7) |
| 2 | `src/qwenpaw/hooks/cron/` | caution | 117 | 86 | PyO3 | Dynamic typing (10); Async and promises (3) |
| 2 | `src/qwenpaw/hooks/session/` | caution | 136 | 84 | PyO3 | Dynamic typing (12); Async and promises (10) |
| 2 | `src/qwenpaw/modes/custom_loop/` | caution | 231 | 80 | PyO3 | Hash iteration order (1); Async and promises (5) |
| 2 | `src/qwenpaw/backup/_utils/signing/` | ready | 356 | 79 | PyO3 | Hash iteration order (5); Dynamic typing (1) |
| 2 | `src/qwenpaw/browser/runtime/observation/` | caution | 236 | 78 | PyO3 | String offsets and slicing (1); Async and promises (12) |
| 2 | `src/qwenpaw/observability/` | blocked | 201 | 74 | PyO3 | Dynamic code (eval, code built at runtime, computed import) (1); Generators (10) |
| 2 | `src/qwenpaw/security/skill_scanner/analyzers/` | caution | 366 | 73 | PyO3 | Regexes built at runtime (2); String offsets and slicing (1) |
| 2 | `src/qwenpaw/providers/services/` | ready | 140 | 72 | PyO3 | Hash iteration order (13); String offsets and slicing (1) |
| 2 | `src/qwenpaw/_compat/` | ready | 218 | 70 | PyO3 | Hash iteration order (3); Runtime changes to code (3) |
| 2 | `src/qwenpaw/app/app_services/` | ready | 262 | 69 | PyO3 | String offsets and slicing (5); Async and promises (24) |
| 2 | `src/qwenpaw/agents/skills/xlsx-en/scripts/` | ready | 252 | 66 | PyO3 | String offsets and slicing (4); Regex features the `regex` crate lacks (1) |
| 2 | `src/qwenpaw/agents/skills/xlsx-zh/scripts/` | ready | 252 | 66 | PyO3 | String offsets and slicing (4); Regex features the `regex` crate lacks (1) |
| 2 | `src/qwenpaw/runtime/commands/` | ready | 230 | 65 | PyO3 | String offsets and slicing (5); Hash iteration order (2) |
| 2 | `src/qwenpaw/agents/tools/websearch/` | ready | 431 | 64 | PyO3 | Hash iteration order (5); Async and promises (49) |
| 2 | `src/qwenpaw/hooks/request_setup/` | caution | 502 | 64 | PyO3 | Dynamic typing (28); Async and promises (15) |
| 2 | `src/qwenpaw/envs/` | ready | 544 | 62 | PyO3 | Hash iteration order (5); State outside the arguments (globals, environment) (4) |
| 2 | `src/qwenpaw/modes/` | ready | 255 | 62 | PyO3 | Hash iteration order (2); Dynamic typing (11) |
| 2 | `src/qwenpaw/app/chats/repo/` | caution | 387 | 60 | PyO3 | String offsets and slicing (3); Async and promises (35) |
| 2 | `src/qwenpaw/providers/oauth/` | ready | 580 | 58 | PyO3 | Hash iteration order (4); Async and promises (5) |
| 2 | `src/qwenpaw/memory/` | blocked | 401 | 57 | PyO3 | Hash iteration order (9); Dynamic code (eval, code built at runtime, computed import) (1) |
| 2 | `src/qwenpaw/agent_stats/` | caution | 507 | 55 | PyO3 | Hash iteration order (3); String offsets and slicing (1) |
| 2 | `src/qwenpaw/app/crons/repo/` | caution | 352 | 55 | PyO3 | String offsets and slicing (4); Hash iteration order (1) |
| 2 | `src/qwenpaw/browser/` | ready | 343 | 54 | PyO3 | String offsets and slicing (2); Async and promises (16) |
| 2 | `src/qwenpaw/backup/` | caution | 609 | 53 | PyO3 | Hash iteration order (4); Async and promises (20) |
| 2 | `src/qwenpaw/modes/goal/` | caution | 928 | 46 | PyO3 | String offsets and slicing (4); Dynamic typing (14) |
| 2 | `src/qwenpaw/market/` | caution | 544 | 45 | PyO3 | Hash iteration order (2); Dynamic typing (10) |
| 2 | `src/qwenpaw/browser/control_link/playwright/` | caution | 896 | 42 | PyO3 | Hash iteration order (5); String offsets and slicing (1) |
| 2 | `src/qwenpaw/backup/_utils/` | caution | 850 | 41 | PyO3 | Hash iteration order (7); String offsets and slicing (2) |
| 2 | `src/qwenpaw/cli/tui/transport/` | caution | 640 | 41 | PyO3 | Hash iteration order (2); Async and promises (89) |
| 2 | `src/qwenpaw/security/skill_scanner/` | caution | 1185 | 36 | PyO3 | Hash iteration order (17); Regexes built at runtime (1) |
| 2 | `src/qwenpaw/agents/context/visual_compression/runtime/` | caution | 503 | 35 | PyO3 | Hash iteration order (7); String offsets and slicing (4) |
| 2 | `src/qwenpaw/app/approvals/` | caution | 781 | 33 | PyO3 | String offsets and slicing (14); Async and promises (29) |
| 2 | `src/qwenpaw/browser/sdk/` | caution | 963 | 33 | PyO3 | Hash iteration order (2); String offsets and slicing (1) |
| 2 | `src/qwenpaw/agents/memory/proactive/` | caution | 1047 | 32 | PyO3 | String offsets and slicing (8); Regex features the `regex` crate lacks (1) |
| 2 | `src/qwenpaw/tauri/` | blocked | 603 | 32 | PyO3 | String offsets and slicing (8); Hash iteration order (1) |
| 2 | `src/qwenpaw/browser/control_link/cdp/` | blocked | 916 | 27 | PyO3 | Hash iteration order (3); String offsets and slicing (2) |
| 2 | `src/qwenpaw/drivers/credentials/` | caution | 819 | 26 | PyO3 | Hash iteration order (2); String offsets and slicing (1) |
| 2 | `src/qwenpaw/market/providers/` | blocked | 742 | 21 | PyO3 | String offsets and slicing (2); Dynamic code (eval, code built at runtime, computed import) (1) |
| 2 | `src/qwenpaw/agents/context/` | caution | 689 | 20 | PyO3 | Hash iteration order (5); String offsets and slicing (2) |
| 2 | `src/qwenpaw/browser/runtime/` | caution | 1006 | 17 | PyO3 | Hash iteration order (8); String offsets and slicing (1) |
| 2 | `src/qwenpaw/backup/_ops/` | caution | 1656 | 14 | PyO3 | Hash iteration order (14); String offsets and slicing (3) |
| 2 | `src/qwenpaw/agents/context/visual_compression/pipeline/` | caution | 917 | 10 | PyO3 | Regex features the `regex` crate lacks (17); Regexes built at runtime (10) |
| 2 | `src/qwenpaw/modes/mission/` | caution | 1747 | 9 | PyO3 | Hash iteration order (4); String offsets and slicing (1) |
| 2 | `src/qwenpaw/drivers/adapters/` | caution | 1548 | 3 | PyO3 | Hash iteration order (13); String offsets and slicing (2) |
| 2 | `src/qwenpaw/token_usage/` | caution | 1351 | 1 | PyO3 | Hash iteration order (3); String offsets and slicing (1) |
| 2 | `src/qwenpaw/` | caution | 1872 | 0 | PyO3 | Hash iteration order (13); String offsets and slicing (10) |
| 2 | `src/qwenpaw/agents/` | caution | 9601 | 0 | PyO3 | Hash iteration order (61); String offsets and slicing (26) |
| 2 | `src/qwenpaw/agents/acp/` | blocked | 4035 | 0 | PyO3 | Hash iteration order (22); String offsets and slicing (15) |
| 2 | `src/qwenpaw/agents/context/scroll/` | caution | 8994 | 0 | PyO3 | Hash iteration order (58); String offsets and slicing (41) |
| 2 | `src/qwenpaw/agents/memory/` | caution | 3886 | 0 | PyO3 | Hash iteration order (19); String offsets and slicing (13) |
| 2 | `src/qwenpaw/agents/skill_system/` | caution | 7573 | 0 | PyO3 | Hash iteration order (39); String offsets and slicing (20) |
| 2 | `src/qwenpaw/agents/tools/` | caution | 9716 | 0 | PyO3 | String offsets and slicing (42); Hash iteration order (26) |
| 2 | `src/qwenpaw/agents/tools/deprecated_browser/` | caution | 5384 | 0 | PyO3 | Hash iteration order (13); String offsets and slicing (3) |
| 2 | `src/qwenpaw/agents/utils/` | caution | 4105 | 0 | PyO3 | Hash iteration order (43); String offsets and slicing (14) |
| 2 | `src/qwenpaw/app/` | blocked | 12336 | 0 | PyO3 | Hash iteration order (99); String offsets and slicing (39) |
| 2 | `src/qwenpaw/app/channels/` | blocked | 12587 | 0 | PyO3 | Hash iteration order (112); String offsets and slicing (11) |
| 2 | `src/qwenpaw/app/chats/` | blocked | 14002 | 0 | PyO3 | Hash iteration order (63); String offsets and slicing (34) |
| 2 | `src/qwenpaw/app/crons/` | blocked | 2426 | 0 | PyO3 | String offsets and slicing (10); Hash iteration order (10) |
| 2 | `src/qwenpaw/app/mail/` | caution | 3573 | 0 | PyO3 | String offsets and slicing (19); Hash iteration order (19) |
| 2 | `src/qwenpaw/app/mcp/` | blocked | 2083 | 0 | PyO3 | Hash iteration order (23); String offsets and slicing (2) |
| 2 | `src/qwenpaw/app/routers/` | blocked | 20424 | 0 | PyO3 | Hash iteration order (85); String offsets and slicing (50) |
| 2 | `src/qwenpaw/app/workspace/` | caution | 2471 | 0 | PyO3 | Hash iteration order (12); Async and promises (178) |
| 2 | `src/qwenpaw/browser/control_link/` | caution | 1469 | 0 | PyO3 | Hash iteration order (18); String offsets and slicing (14) |
| 2 | `src/qwenpaw/browser/control_link/chrome/` | blocked | 2067 | 0 | PyO3 | Hash iteration order (17); String offsets and slicing (5) |
| 2 | `src/qwenpaw/browser/execution/` | blocked | 2019 | 0 | PyO3 | Hash iteration order (24); Dynamic code (eval, code built at runtime, computed import) (4) |
| 2 | `src/qwenpaw/channel_protocol/` | blocked | 7026 | 0 | PyO3 | Hash iteration order (155); String offsets and slicing (15) |
| 2 | `src/qwenpaw/checkpoints/` | caution | 4391 | 0 | PyO3 | Hash iteration order (37); String offsets and slicing (24) |
| 2 | `src/qwenpaw/cli/` | blocked | 13639 | 0 | PyO3 | Hash iteration order (68); String offsets and slicing (17) |
| 2 | `src/qwenpaw/cli/tui/` | caution | 2039 | 0 | PyO3 | String offsets and slicing (15); Hash iteration order (8) |
| 2 | `src/qwenpaw/cli/tui/widgets/` | caution | 1694 | 0 | PyO3 | String offsets and slicing (10); Hash iteration order (6) |
| 2 | `src/qwenpaw/config/` | blocked | 5798 | 0 | PyO3 | Hash iteration order (29); String offsets and slicing (9) |
| 2 | `src/qwenpaw/drivers/` | caution | 2838 | 0 | PyO3 | Hash iteration order (49); String offsets and slicing (2) |
| 2 | `src/qwenpaw/governance/` | caution | 4527 | 0 | PyO3 | String offsets and slicing (36); Hash iteration order (31) |
| 2 | `src/qwenpaw/hub/` | blocked | 8326 | 0 | PyO3 | Hash iteration order (59); String offsets and slicing (16) |
| 2 | `src/qwenpaw/hub/model_service/` | blocked | 2289 | 0 | PyO3 | Hash iteration order (16); String offsets and slicing (10) |
| 2 | `src/qwenpaw/loop/gates/` | caution | 1809 | 0 | PyO3 | String offsets and slicing (5); Hash iteration order (4) |
| 2 | `src/qwenpaw/modes/advisor/` | caution | 2211 | 0 | PyO3 | String offsets and slicing (11); Hash iteration order (6) |
| 2 | `src/qwenpaw/modes/coding/` | blocked | 905 | 0 | PyO3 | String offsets and slicing (7); Hash iteration order (3) |
| 2 | `src/qwenpaw/pawapp/` | blocked | 3126 | 0 | PyO3 | Hash iteration order (13); Async and promises (283) |
| 2 | `src/qwenpaw/plugins/` | blocked | 46183 | 0 | PyO3 | Hash iteration order (434); String offsets and slicing (88) |
| 2 | `src/qwenpaw/plugins/execution/` | blocked | 7130 | 0 | PyO3 | Hash iteration order (114); String offsets and slicing (38) |
| 2 | `src/qwenpaw/portability/` | caution | 6746 | 0 | PyO3 | Hash iteration order (87); String offsets and slicing (22) |
| 2 | `src/qwenpaw/portability/providers/` | caution | 5546 | 0 | PyO3 | Hash iteration order (49); String offsets and slicing (27) |
| 2 | `src/qwenpaw/providers/` | caution | 17772 | 0 | PyO3 | Hash iteration order (179); String offsets and slicing (31) |
| 2 | `src/qwenpaw/remote_access/` | caution | 2166 | 0 | PyO3 | Hash iteration order (23); String offsets and slicing (7) |
| 2 | `src/qwenpaw/runtime/` | caution | 6690 | 0 | PyO3 | Hash iteration order (37); String offsets and slicing (13) |
| 2 | `src/qwenpaw/runtime/backends/` | caution | 1630 | 0 | PyO3 | Hash iteration order (11); String offsets and slicing (2) |
| 2 | `src/qwenpaw/runtime/commands/control/` | caution | 1691 | 0 | PyO3 | String offsets and slicing (30); Hash iteration order (8) |
| 2 | `src/qwenpaw/sandbox/` | caution | 8508 | 0 | PyO3 | Hash iteration order (31); String offsets and slicing (15) |
| 2 | `src/qwenpaw/security/` | caution | 935 | 0 | PyO3 | String offsets and slicing (18); Hash iteration order (13) |
| 2 | `src/qwenpaw/security/tool_guard/` | caution | 2126 | 0 | PyO3 | Hash iteration order (63); String offsets and slicing (34) |
| 2 | `src/qwenpaw/security/tool_guard/guardians/` | caution | 1631 | 0 | PyO3 | String offsets and slicing (20); Hash iteration order (13) |
| 2 | `src/qwenpaw/services/` | blocked | 2144 | 0 | PyO3 | Hash iteration order (10); String offsets and slicing (8) |
| 2 | `src/qwenpaw/tool_calls/` | caution | 1596 | 0 | PyO3 | Hash iteration order (3); Async and promises (125) |
| 2 | `src/qwenpaw/utils/` | blocked | 4530 | 0 | PyO3 | String offsets and slicing (20); Hash iteration order (16) |
| 3 | `plugins/hub/aliyun-hub/` | ready | 10 | 100 | PyO3 | Dynamic typing (1) |
| 3 | `plugins/hub/clawhub-hub/` | ready | 10 | 100 | PyO3 | Dynamic typing (1) |
| 3 | `plugins/hub/modelscope-hub/` | ready | 10 | 100 | PyO3 | Dynamic typing (1) |
| 3 | `plugins/hub/qwenpaw-hub/` | ready | 10 | 100 | PyO3 | Dynamic typing (1) |
| 3 | `plugins/memory/adbpg/` | ready | 25 | 100 | PyO3 | - |
| 3 | `plugins/memory/powercontext/` | ready | 29 | 100 | PyO3 | - |
| 3 | `scripts/channel_isolation/` | caution | 60 | 100 | PyO3 | Exceptions (3) |
| 3 | `src/qwenpaw/agents/hooks/` | caution | 89 | 99 | PyO3 | String offsets and slicing (1); Dynamic typing (1) |
| 3 | `src/qwenpaw/plugins/templates/channel/` | caution | 44 | 93 | PyO3 | Async and promises (15); Class inheritance (1) |
| 3 | `plugins/transcription/local-whisper/` | ready | 65 | 92 | PyO3 | Dynamic typing (5); Exceptions (2) |
| 3 | `src/qwenpaw/services/workspace_manager/` | caution | 117 | 91 | PyO3 | Hash iteration order (1); Async and promises (2) |
| 3 | `src/qwenpaw/plugins/templates/hello/` | ready | 82 | 90 | PyO3 | Async and promises (12); Dynamic typing (3) |
| 3 | `plugins/middleware-demo/thinking-log-middleware/` | ready | 49 | 88 | PyO3 | Dynamic typing (2); Generators (2) |
| 3 | `src/qwenpaw/tunnel/` | caution | 338 | 80 | PyO3 | Async and promises (39); Integer width and overflow (2) |
| 3 | `plugins/middleware-demo/tracing-middleware/` | ready | 58 | 79 | PyO3 | String offsets and slicing (1); Dynamic typing (3) |
| 3 | `plugins/bundle/chrome/api/` | blocked | 145 | 76 | PyO3 | Async and promises (13); Dynamic typing (1) |
| 3 | `plugins/tool/gpt-image2/` | ready | 556 | 67 | PyO3 | Hash iteration order (4); Async and promises (6) |
| 3 | `scripts/startup_profile/` | ready | 432 | 66 | PyO3 | String offsets and slicing (2); Regex features the `regex` crate lacks (1) |
| 3 | `plugins/apps/qwenpaw-creator/backend/services/file_agent_runtime/prompts/` | ready | 581 | 63 | PyO3 | String offsets and slicing (3); Hash iteration order (3) |
| 3 | `plugins/tool/qwen-image/` | ready | 716 | 54 | PyO3 | Hash iteration order (2); Async and promises (13) |
| 3 | `plugins/tool/wan27/` | ready | 936 | 54 | PyO3 | Hash iteration order (2); Async and promises (18) |
| 3 | `plugins/memory/adbpg/backend/` | caution | 503 | 53 | PyO3 | String offsets and slicing (3); Hash iteration order (2) |
| 3 | `plugins/bundle/omp_workflows/shared/` | caution | 715 | 46 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 3 | `plugins/bundle/chrome/` | caution | 878 | 44 | PyO3 | String offsets and slicing (4); Hash iteration order (3) |
| 3 | `plugins/channel/mqtt/qwenpaw_channel_mqtt/` | caution | 489 | 43 | PyO3 | Hash iteration order (5); Async and promises (63) |
| 3 | `src/qwenpaw/app/channels/console/` | caution | 779 | 42 | PyO3 | String offsets and slicing (1); Hash iteration order (1) |
| 3 | `plugins/bundle/computer-use/computer_use/transport/` | caution | 907 | 38 | PyO3 | String offsets and slicing (2); Async and promises (78) |
| 3 | `plugins/bundle/cloudpaw/routers/` | blocked | 593 | 33 | PyO3 | String offsets and slicing (3); Regex features the `regex` crate lacks (3) |
| 3 | `plugins/channel/imessage/qwenpaw_channel_imessage/` | caution | 710 | 31 | PyO3 | String offsets and slicing (5); Hash iteration order (3) |
| 3 | `plugins/memory/powercontext/backend/` | caution | 863 | 28 | PyO3 | Hash iteration order (7); String offsets and slicing (5) |
| 3 | `plugins/memory/openviking/backend/` | blocked | 855 | 21 | PyO3 | Hash iteration order (8); String offsets and slicing (6) |
| 3 | `plugins/apps/agent-kanban/backend/` | blocked | 1044 | 13 | PyO3 | String offsets and slicing (2); Hash iteration order (1) |
| 3 | `plugins/channel/mattermost/qwenpaw_channel_mattermost/` | caution | 880 | 12 | PyO3 | String offsets and slicing (8); Hash iteration order (4) |
| 3 | `scripts/review-bot/` | caution | 1465 | 10 | PyO3 | String offsets and slicing (9); Regex features the `regex` crate lacks (5) |
| 3 | `plugins/bundle/cloudpaw/tools/` | caution | 1253 | 7 | PyO3 | Hash iteration order (12); String offsets and slicing (4) |
| 3 | `plugins/channel/azure_bot/qwenpaw_channel_azure_bot/` | caution | 1272 | 6 | PyO3 | String offsets and slicing (3); Hash iteration order (3) |
| 3 | `plugins/channel/discord/qwenpaw_channel_discord/` | caution | 955 | 5 | PyO3 | Hash iteration order (7); String offsets and slicing (4) |
| 3 | `plugins/harness/qoder/` | caution | 1482 | 3 | PyO3 | Hash iteration order (12); Async and promises (177) |
| 3 | `plugins/apps/qwenpaw-creator/backend/api/` | blocked | 12314 | 0 | PyO3 | Hash iteration order (54); String offsets and slicing (23) |
| 3 | `plugins/apps/qwenpaw-creator/backend/models/` | caution | 10348 | 0 | PyO3 | Hash iteration order (174); String offsets and slicing (51) |
| 3 | `plugins/apps/qwenpaw-creator/backend/services/` | caution | 3987 | 0 | PyO3 | Hash iteration order (61); String offsets and slicing (28) |
| 3 | `plugins/apps/qwenpaw-creator/backend/services/media_files/live_operation/` | blocked | 2973 | 0 | PyO3 | Hash iteration order (19); String offsets and slicing (8) |
| 3 | `plugins/apps/qwenpaw-data/backend/` | blocked | 2474 | 0 | PyO3 | Hash iteration order (15); String offsets and slicing (9) |
| 3 | `plugins/bundle/computer-use/computer_use/` | blocked | 1692 | 0 | PyO3 | Hash iteration order (21); String offsets and slicing (3) |
| 3 | `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/` | blocked | 1438 | 0 | PyO3 | Hash iteration order (7); String offsets and slicing (5) |
| 3 | `plugins/channel/dingtalk/qwenpaw_channel_dingtalk/` | caution | 4983 | 0 | PyO3 | String offsets and slicing (19); Hash iteration order (18) |
| 3 | `plugins/channel/feishu/qwenpaw_channel_feishu/` | caution | 3331 | 0 | PyO3 | String offsets and slicing (26); Hash iteration order (22) |
| 3 | `plugins/channel/matrix/qwenpaw_channel_matrix/` | caution | 3585 | 0 | PyO3 | Hash iteration order (16); String offsets and slicing (8) |
| 3 | `plugins/channel/onebot/qwenpaw_channel_onebot/` | caution | 2227 | 0 | PyO3 | Hash iteration order (29); String offsets and slicing (17) |
| 3 | `plugins/channel/qq/qwenpaw_channel_qq/` | caution | 2715 | 0 | PyO3 | Hash iteration order (47); String offsets and slicing (9) |
| 3 | `plugins/channel/sip/qwenpaw_channel_sip/` | caution | 2324 | 0 | PyO3 | Hash iteration order (8); String offsets and slicing (2) |
| 3 | `plugins/channel/slack/qwenpaw_channel_slack/` | caution | 2399 | 0 | PyO3 | Hash iteration order (18); String offsets and slicing (10) |
| 3 | `plugins/channel/telegram/qwenpaw_channel_telegram/` | caution | 1874 | 0 | PyO3 | Hash iteration order (13); String offsets and slicing (12) |
| 3 | `plugins/channel/wechat/qwenpaw_channel_wechat/` | caution | 1722 | 0 | PyO3 | String offsets and slicing (4); Hash iteration order (4) |
| 3 | `plugins/channel/wecom/qwenpaw_channel_wecom/` | caution | 2485 | 0 | PyO3 | Hash iteration order (15); Regex features the `regex` crate lacks (5) |
| 3 | `plugins/channel/xiaoyi/qwenpaw_channel_xiaoyi/` | caution | 1661 | 0 | PyO3 | String offsets and slicing (7); Hash iteration order (7) |
| 3 | `plugins/channel/yuanbao/qwenpaw_channel_yuanbao/` | caution | 2889 | 0 | PyO3 | String offsets and slicing (16); Hash iteration order (11) |
| 3 | `plugins/harness/codex/` | blocked | 2060 | 0 | PyO3 | Hash iteration order (16); String offsets and slicing (4) |
| 3 | `plugins/protocol/mcp/` | caution | 2877 | 0 | PyO3 | Hash iteration order (27); String offsets and slicing (7) |
| 3 | `plugins/provider/local-llamacpp/` | caution | 3775 | 0 | PyO3 | Hash iteration order (10); String offsets and slicing (4) |
| 3 | `scripts/` | caution | 3907 | 0 | PyO3 | Hash iteration order (44); String offsets and slicing (5) |
| 3 | `scripts/pack/` | caution | 2346 | 0 | PyO3 | Hash iteration order (40); String offsets and slicing (7) |
| 4 | `plugins/memory/openviking/` | ready | 29 | 100 | PyO3 | Exceptions (1) |
| 4 | `plugins/bundle/computer-use/` | caution | 132 | 94 | PyO3 | Dynamic typing (3); State outside the arguments (globals, environment) (1) |
| 4 | `plugins/bundle/omp_workflows/ultrawork/` | ready | 235 | 75 | PyO3 | Async and promises (18); Dynamic typing (2) |
| 4 | `plugins/bundle/omp_workflows/ralph/` | ready | 293 | 74 | PyO3 | Async and promises (14); Dynamic typing (2) |
| 4 | `plugins/bundle/omp_workflows/ultraqa/` | ready | 293 | 68 | PyO3 | String offsets and slicing (2); Async and promises (14) |
| 4 | `plugins/bundle/omp_workflows/autopilot/` | ready | 461 | 63 | PyO3 | Hash iteration order (2); Async and promises (20) |
| 4 | `plugins/bundle/omp_workflows/team/` | ready | 426 | 59 | PyO3 | Hash iteration order (2); Regex features the `regex` crate lacks (1) |
| 4 | `plugins/bundle/cloudpaw/` | caution | 1775 | 10 | PyO3 | Runtime changes to code (3); Hash iteration order (2) |
| 4 | `plugins/apps/qwenpaw-creator/backend/services/file_agent_runtime/` | caution | 20994 | 0 | PyO3 | Hash iteration order (212); String offsets and slicing (115) |
| 4 | `plugins/bundle/qwenpaw-pet/` | blocked | 1531 | 0 | PyO3 | Runtime changes to code (8); String offsets and slicing (6) |
| 4 | `plugins/channel/voice/qwenpaw_channel_voice/` | caution | 1962 | 0 | PyO3 | Hash iteration order (15); Async and promises (243) |
| 5 | `plugins/bundle/omp_workflows/` | ready | 27 | 100 | PyO3 | Dynamic typing (1) |
| 5 | `plugins/apps/qwenpaw-creator/backend/` | blocked | 645 | 47 | PyO3 | Async and promises (92); Dynamic typing (9) |

### 2. qwenpawmail-mcp (`packages/qwenpawmail-mcp`, portable, 1 test file)

| Wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `packages/qwenpawmail-mcp/src/qwenpawmail_mcp/` | caution | 3561 | 0 | PyO3 | Hash iteration order (17); String offsets and slicing (11) |

## PyPI dependencies

| Package | Units | Rust | Fit | Note |
| --- | ---: | --- | --- | --- |
| `fastapi` | 24 | - | none | Web framework: keep the app in Python. |
| `starlette` | 10 | - | none | Web framework: keep the app in Python. |
| `uvicorn` | 5 | axum | none | a server is an application rewrite, not a port |
| `agentscope` | 62 | ? | unknown |  |
| `defusedxml` | 16 | ? | unknown |  |
| `psutil` | 13 | ? | unknown |  |
| `packaging` | 12 | ? | unknown |  |
| `jsonschema` | 5 | ? | unknown |  |
| `dashscope` | 4 | ? | unknown |  |
| `markdown-it` | 4 | ? | unknown |  |
| `oss2` | 4 | ? | unknown |  |
| `pdf2image` | 4 | ? | unknown |  |
| `reme` | 4 | ? | unknown |  |
| `anthropic` | 3 | ? | unknown |  |
| `apscheduler` | 3 | ? | unknown |  |
| `filelock` | 3 | ? | unknown |  |
| `frontmatter` | 3 | ? | unknown |  |
| `json-repair` | 3 | ? | unknown |  |
| `openai` | 3 | ? | unknown |  |
| `alibabacloud-tea-openapi` | 2 | ? | unknown |  |
| `alibabacloud-tea-util` | 2 | ? | unknown |  |
| `certifi` | 2 | ? | unknown |  |
| `dotenv` | 2 | ? | unknown |  |
| `google` | 2 | ? | unknown |  |
| `langfuse` | 2 | ? | unknown |  |
| `openpyxl` | 2 | ? | unknown |  |
| `pdfplumber` | 2 | ? | unknown |  |
| `pypdf` | 2 | ? | unknown |  |
| `referencing` | 2 | ? | unknown |  |
| `textual` | 2 | ? | unknown |  |
| `yarl` | 2 | ? | unknown |  |
| `aibot` | 1 | ? | unknown |  |
| `alibabacloud-credentials` | 1 | ? | unknown |  |
| `alibabacloud-dingtalk` | 1 | ? | unknown |  |
| `audioop-lts` | 1 | ? | unknown |  |
| `context-manager` | 1 | ? | unknown |  |
| `crypto` | 1 | ? | unknown |  |
| `cv2` | 1 | ? | unknown |  |
| `darabonba` | 1 | ? | unknown |  |
| `dashscope-realtime` | 1 | ? | unknown |  |
| `dingtalk-stream` | 1 | ? | unknown |  |
| `download-types` | 1 | ? | unknown |  |
| `easyocr` | 1 | ? | unknown |  |
| `fiona` | 1 | ? | unknown |  |
| `geopandas` | 1 | ? | unknown |  |
| `httpx-sse` | 1 | ? | unknown |  |
| `huggingface-hub` | 1 | ? | unknown |  |
| `imap-tools` | 1 | ? | unknown |  |
| `jsonschema-specifications` | 1 | ? | unknown |  |
| `keyring` | 1 | ? | unknown |  |
| `lark-oapi` | 1 | ? | unknown |  |
| `librosa` | 1 | ? | unknown |  |
| `linkify-it` | 1 | ? | unknown |  |
| `livekit` | 1 | ? | unknown |  |
| `model-types` | 1 | ? | unknown |  |
| `modelscope-hub` | 1 | ? | unknown |  |
| `mpl-toolkits` | 1 | ? | unknown |  |
| `msal` | 1 | ? | unknown |  |
| `mss` | 1 | ? | unknown |  |
| `multidict` | 1 | ? | unknown |  |
| `nbformat` | 1 | ? | unknown |  |
| `nio` | 1 | ? | unknown |  |
| `opencc` | 1 | ? | unknown |  |
| `paho` | 1 | ? | unknown |  |
| `pkg-resources` | 1 | ? | unknown |  |
| `pyinstaller` | 1 | ? | unknown |  |
| `pypdfium2` | 1 | ? | unknown |  |
| `pyside6` | 1 | ? | unknown |  |
| `pyvoip` | 1 | ? | unknown |  |
| `qoder-agent-sdk` | 1 | ? | unknown |  |
| `questionary` | 1 | ? | unknown |  |
| `resvg-py` | 1 | ? | unknown |  |
| `runtime-release` | 1 | ? | unknown |  |
| `segno` | 1 | ? | unknown |  |
| `shortuuid` | 1 | ? | unknown |  |
| `slack-bolt` | 1 | ? | unknown |  |
| `slack-sdk` | 1 | ? | unknown |  |
| `tea` | 1 | ? | unknown |  |
| `tree-sitter` | 1 | ? | unknown |  |
| `tree-sitter-bash` | 1 | ? | unknown |  |
| `trimesh` | 1 | ? | unknown |  |
| `twilio` | 1 | ? | unknown |  |
| `typesafe-sdk` | 1 | ? | unknown |  |
| `watchfiles` | 1 | ? | unknown |  |
| `wcmatch` | 1 | ? | unknown |  |
| `webview` | 1 | ? | unknown |  |
| `whisper` | 1 | ? | unknown |  |
| `pydantic` | 46 | serde, garde | partial | Validation errors will differ. |
| `pil` | 21 | image | partial |  |
| `yaml` | 14 | serde_yaml_ng, saphyr | partial | Round-tripping comments is not covered. |
| `lxml` | 6 | quick-xml, scraper | partial |  |
| `numpy` | 5 | ndarray | partial | Broadcasting and dtype rules differ; check numerics. |
| `cryptography` | 4 | ring, RustCrypto crates | partial |  |
| `anyio` | 2 | tokio | partial |  |
| `imageio-ffmpeg` | 1 | ffmpeg-next | partial | Binds the C libraries. For pure Rust, remade-ffmpeg covers a subset of codecs (and has an ffmpeg-compatible CLI): check its codec table. |
| `matplotlib` | 1 | plotters | partial |  |
| `pandas` | 1 | polars | partial | Different API; port by behavior, not by call. |
| `psycopg` | 1 | sqlx | partial | ORM layers port by hand. |
| `httpx` | 55 | reqwest | good |  |
| `aiohttp` | 9 | reqwest | good |  |
| `click` | 6 | clap | good |  |
| `websockets` | 5 | tokio-tungstenite | good |  |
| `aiofiles` | 4 | tokio::fs | good |  |
| `rich` | 3 | owo-colors, anstream | good |  |
| `jwt` | 2 | jsonwebtoken | good |  |
| `requests` | 2 | reqwest | good |  |
| `websocket` | 2 | tokio-tungstenite | good |  |
| `google.protobuf` | 1 | prost | good |  |

## Blocked

- `plugins/apps/agent-kanban/backend/`: `fastapi` has no Rust equivalent.
- `plugins/apps/qwenpaw-creator/backend/`: `fastapi` has no Rust equivalent.
- `plugins/apps/qwenpaw-creator/backend/api/`: `fastapi` has no Rust equivalent.
- `plugins/apps/qwenpaw-creator/backend/services/media_files/live_operation/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `plugins/apps/qwenpaw-creator/backend/utils/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/renderers/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `plugins/apps/qwenpaw-data/backend/`: `fastapi` has no Rust equivalent.
- `plugins/bundle/chrome/api/`: `fastapi` has no Rust equivalent.
- `plugins/bundle/cloudpaw/routers/`: `fastapi` has no Rust equivalent.
- `plugins/bundle/computer-use/computer_use/`: `fastapi` has no Rust equivalent.
- `plugins/bundle/qwenpaw-pet/`: `fastapi` has no Rust equivalent.
- `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/`: `fastapi` has no Rust equivalent.
- `plugins/harness/codex/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `plugins/memory/openviking/backend/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/agents/acp/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/app/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/app/channels/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/app/chats/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/app/crons/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/app/mcp/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/app/routers/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/browser/control_link/cdp/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/browser/control_link/chrome/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/browser/execution/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/channel_protocol/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/cli/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/config/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/hub/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/hub/model_service/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/market/providers/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/memory/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/modes/coding/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/observability/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/pawapp/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/plugins/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/plugins/execution/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/services/`: Uses dynamic code (eval, code built at runtime or computed imports).
- `src/qwenpaw/tauri/`: `uvicorn` has no Rust equivalent.
- `src/qwenpaw/user_assets/`: `fastapi` has no Rust equivalent.
- `src/qwenpaw/utils/`: `fastapi` has no Rust equivalent.

## Risk guide

- **String offsets and slicing** (High): Rust slices strings at UTF-8 byte offsets that fall on character boundaries. Convert offsets from the source's indexing units as needed and test with non-ASCII text.
- **Regex features the `regex` crate lacks** (High): Lookaround, backreferences and the `y` flag are not in the `regex` crate. Use `fancy-regex` for those patterns, or rewrite them, and test them on non-ASCII text: `\w`, `\b` and case-insensitive matching differ between engines even where a pattern compiles. JS `/i` without `u` never matches a non-ASCII letter to an ASCII one, Rust `(?i)` does (`ſ` matches `s`, the Kelvin sign `K` matches `k`): write `(?i-u)` or compare with `eq_ignore_ascii_case`.
- **Regexes built at runtime** (High): Patterns come from data or config, in the original language's regex syntax. Rust regex syntax differs, so user-visible behavior can change. Pin it with tests on real patterns.
- **Dynamic code (eval, code built at runtime, computed import)** (High): eval, code built and run at runtime, and computed imports have no Rust equivalent. Keep this part in the original language or replace it with an explicit registry.
- **Dynamic typing** (Medium): Values whose shape is checked at runtime need an explicit Rust enum or `serde_json::Value`.
- **Exceptions** (Low): Represent source exceptions with `Result`. Preserve the original exception type and message when errors cross the bridge.
- **Async and promises** (Medium): Promises become futures. Bridge with napi-rs `async fn` or `wasm-bindgen-futures`, or keep the async shell in JS and port the sync core.
- **Generators** (Medium): Lazy generators become iterators, or return a collected Vec across the bridge.
- **Class inheritance** (Medium): Class hierarchies become traits plus composition; `instanceof` checks become enums.
- **Reflection and prototypes** (Medium): Proxy, Reflect, Symbol and prototype tricks need a redesign, not a translation.
- **Number semantics** (Low): JS numbers are f64; bitwise ops truncate to i32; parseInt is lenient. Pick Rust integer types deliberately. Printing differs: `${n}` gives `1e+21`, `1e-7` and `0` for -0 where Rust's `{}` does not, so use `js::number_to_string`. `Math.round` rounds halves up (-2.5 gives -2), Rust's `round` away from zero: use `js::math_round`. `toFixed` rounds exact halves up ((2.5).toFixed(0) is "3"), Rust's `{:.0}` to even.
- **Integer width and overflow** (Medium): Python ints never overflow; C, Go and Java ints wrap or are undefined on overflow. Pick i64, i128 or a bignum crate deliberately, and use wrapping_* where the source wraps.
- **Division and modulo** (Medium): Python `//` and `%` floor toward negative infinity (the remainder takes the sign of the divisor); Rust `/` and `%` truncate. `div_euclid` and `rem_euclid` equal the floor forms only for a positive divisor (`7.div_euclid(-2)` is -3, Python's `7 // -2` is -4): write `q = a / b; if a % b != 0 && (a < 0) != (b < 0) { q - 1 }` and `r = a % b; if r != 0 && (r < 0) != (b < 0) { r + b }`, and record negative divisors. C division by zero is undefined.
- **Hash iteration order** (High): Set and map iteration order comes from the source language's hash function. A port cannot reproduce it: sort before output, or make the order part of the contract.
- **Concurrency** (Medium): Threads, goroutines and locks need a design in Rust (channels, Send/Sync), not a line-by-line translation; keep concurrency in the caller where possible.
- **Runtime changes to code** (High): Code that rewrites classes or modules at runtime has no Rust equivalent: keep it in the source language and port the stable parts.
- **numpy array parameters** (High): `record` passes JSON values, never numpy arrays, so a function that takes `np.ndarray` gets no valid cases on the unit path. Record the app instead (`app record`, `app replay`), or port the function together with a caller that takes and returns plain lists.
- **Clock and random numbers** (Low): Results that depend on the time or on random numbers differ on every run, so a plain recording cannot pin them down. Record with `record --pin-clock` (TS/JS with the napi bridge, Python): `Date.now()`, `new Date()` and `Math.random` (`time.time`, `datetime.now` and `random`) then return fixed values during record, diff and gate, and the port reads the same ones from `src/port/pinned.rs` (`now_ms()`, `random()`, a documented mulberry32). Or pass the time and the seed in as parameters.
- **State outside the arguments (globals, environment)** (Medium): A function that reads or changes a module, package or global variable, or reads the environment, does not depend on its arguments alone: a port owns a second copy of the variable (other code of the source module no longer sees its changes) and a recording holds this machine's value. `bridge` keeps such an export in the source language; port it together with the state, or pass the state in as a parameter.

## Whole app

Shape: **server**.

| Entry point | Kind | Found from |
| --- | --- | --- |
| qwenpaw: `qwenpaw.cli.main:cli` | cli | pyproject.toml scripts |
| copaw: `qwenpaw.cli.main:cli` | cli | pyproject.toml scripts |
| qwenpawmail-mcp: `qwenpawmail_mcp.__main__:main` | cli | pyproject.toml scripts |
| `packages/qwenpawmail-mcp/src/qwenpawmail_mcp/__main__.py` | cli | `if __name__ == "__main__"` at packages/qwenpawmail-mcp/src/qwenpawmail_mcp/__main__.py:29 |
| `plugins/apps/qwenpaw-creator/backend/dev_main.py` | server | `FastAPI(` at plugins/apps/qwenpaw-creator/backend/dev_main.py:105 |
| `plugins/apps/qwenpaw-creator/backend/scripts/continuity_audit.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-creator/backend/scripts/continuity_audit.py:242 |
| `plugins/apps/qwenpaw-creator/backend/scripts/elide_stored_project_snapshots.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-creator/backend/scripts/elide_stored_project_snapshots.py:412 |
| `plugins/apps/qwenpaw-creator/backend/scripts/recover_completed_r2v_materialization.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-creator/backend/scripts/recover_completed_r2v_materialization.py:245 |
| `plugins/apps/qwenpaw-creator/backend/scripts/seed_demo_projects.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-creator/backend/scripts/seed_demo_projects.py:269 |
| `plugins/apps/qwenpaw-creator/backend/scripts/smoke_web_grounding.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-creator/backend/scripts/smoke_web_grounding.py:291 |
| `plugins/apps/qwenpaw-creator/backend/services/media_files/motion_engine.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-creator/backend/services/media_files/motion_engine.py:302 |
| `plugins/apps/qwenpaw-creator/scripts/build_example_archive.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-creator/scripts/build_example_archive.py:801 |
| `plugins/apps/qwenpaw-creator/scripts/dev_watch.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-creator/scripts/dev_watch.py:170 |
| `plugins/apps/qwenpaw-data/backend/service_entry.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-data/backend/service_entry.py:32 |
| `plugins/apps/qwenpaw-data/docker/seed/seed.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-data/docker/seed/seed.py:264 |
| `plugins/apps/qwenpaw-data/scripts/check-runtime.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-data/scripts/check-runtime.py:38 |
| `plugins/apps/qwenpaw-data/scripts/verify-data-console.py` | cli | `if __name__ == "__main__"` at plugins/apps/qwenpaw-data/scripts/verify-data-console.py:263 |
| `plugins/bundle/chrome/assets/scripts/nm_host.py` | cli | `if __name__ == "__main__"` at plugins/bundle/chrome/assets/scripts/nm_host.py:492 |
| `plugins/bundle/cloudpaw/skills/terraform-cli-setup/scripts/setup_terraform.py` | cli | `if __name__ == "__main__"` at plugins/bundle/cloudpaw/skills/terraform-cli-setup/scripts/setup_terraform.py:231 |
| `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/__main__.py` | cli | `if __name__ == "__main__"` at plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/__main__.py:5 |
| `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/app.py` | cli | `if __name__ == "__main__"` at plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/app.py:171 |
| `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/cli.py` | cli | `if __name__ == "__main__"` at plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/cli.py:224 |
| `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/server.py` | server | `FastAPI(` at plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/server.py:87 |
| `plugins/provider/local-llamacpp/llamacpp.py` | server | `.listen(` at plugins/provider/local-llamacpp/llamacpp.py:682 |
| `plugins/provider/local-llamacpp/workers.py` | cli | `if __name__ == "__main__"` at plugins/provider/local-llamacpp/workers.py:16 |
| `scripts/channel_isolation/sync_shared_channel_descriptors.py` | cli | `if __name__ == "__main__"` at scripts/channel_isolation/sync_shared_channel_descriptors.py:70 |
| `scripts/check_channel_contracts.py` | cli | `if __name__ == "__main__"` at scripts/check_channel_contracts.py:1636 |
| `scripts/check_plugin_sdk_artifacts.py` | cli | `if __name__ == "__main__"` at scripts/check_plugin_sdk_artifacts.py:403 |
| `scripts/cleanup_legacy_sessions.py` | cli | `if __name__ == "__main__"` at scripts/cleanup_legacy_sessions.py:7 |
| `scripts/cleanup_windows_sandbox.py` | cli | `if __name__ == "__main__"` at scripts/cleanup_windows_sandbox.py:1290 |
| `scripts/gen_browser_manual.py` | cli | `if __name__ == "__main__"` at scripts/gen_browser_manual.py:37 |
| `scripts/github/real_behavior_proof_check.py` | cli | `if __name__ == "__main__"` at scripts/github/real_behavior_proof_check.py:103 |
| `scripts/pack-tauri/generate_update_manifest.py` | cli | `if __name__ == "__main__"` at scripts/pack-tauri/generate_update_manifest.py:299 |
| `scripts/pack-tauri/stage_channel_runtime.py` | cli | `if __name__ == "__main__"` at scripts/pack-tauri/stage_channel_runtime.py:471 |
| `scripts/pack-tauri/stage_node_runtime.py` | cli | `if __name__ == "__main__"` at scripts/pack-tauri/stage_node_runtime.py:152 |
| `scripts/pack-tauri/stage_python_runtime.py` | cli | `if __name__ == "__main__"` at scripts/pack-tauri/stage_python_runtime.py:249 |
| `scripts/pack-tauri/verify_optional_audio.py` | cli | `if __name__ == "__main__"` at scripts/pack-tauri/verify_optional_audio.py:82 |
| `scripts/pack/build_common.py` | cli | `if __name__ == "__main__"` at scripts/pack/build_common.py:259 |
| `scripts/pack/check_plugin_versions.py` | cli | `if __name__ == "__main__"` at scripts/pack/check_plugin_versions.py:455 |
| `scripts/pack/generate_oss_metadata.py` | cli | `if __name__ == "__main__"` at scripts/pack/generate_oss_metadata.py:221 |
| `scripts/pack/generate_plugin_metadata.py` | cli | `if __name__ == "__main__"` at scripts/pack/generate_plugin_metadata.py:999 |
| `scripts/pack/merge_plugin_index.py` | cli | `if __name__ == "__main__"` at scripts/pack/merge_plugin_index.py:123 |
| `scripts/pack/migrate_legacy_harnesses.py` | cli | `if __name__ == "__main__"` at scripts/pack/migrate_legacy_harnesses.py:34 |
| `scripts/pack/patch_main_index.py` | cli | `if __name__ == "__main__"` at scripts/pack/patch_main_index.py:60 |
| `scripts/pack/sync_harness_helpers.py` | cli | `if __name__ == "__main__"` at scripts/pack/sync_harness_helpers.py:65 |
| `scripts/pack/validate_channel_contracts.py` | cli | `if __name__ == "__main__"` at scripts/pack/validate_channel_contracts.py:214 |
| `scripts/pack/verify_desktop_artifacts.py` | cli | `if __name__ == "__main__"` at scripts/pack/verify_desktop_artifacts.py:250 |
| `scripts/piccolo_runtime.py` | cli | `if __name__ == "__main__"` at scripts/piccolo_runtime.py:536 |
| `scripts/review-bot/review_runner.py` | cli | `if __name__ == "__main__"` at scripts/review-bot/review_runner.py:1153 |
| `scripts/review-bot/setup_review_workspace.py` | cli | `if __name__ == "__main__"` at scripts/review-bot/setup_review_workspace.py:427 |
| `scripts/run_tests.py` | cli | `if __name__ == "__main__"` at scripts/run_tests.py:339 |
| `scripts/startup_profile/analyze.py` | cli | `if __name__ == "__main__"` at scripts/startup_profile/analyze.py:321 |
| `scripts/startup_profile/tracer.py` | cli | `if __name__ == "__main__"` at scripts/startup_profile/tracer.py:222 |
| `scripts/verify/desktop_verify.py` | cli | `if __name__ == "__main__"` at scripts/verify/desktop_verify.py:1199 |
| `scripts/verify/verify_tauri_linux.py` | cli | `if __name__ == "__main__"` at scripts/verify/verify_tauri_linux.py:153 |
| `src/qwenpaw/__main__.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/__main__.py:5 |
| `src/qwenpaw/agents/acp/server.py` | server | `FastAPI(` at src/qwenpaw/agents/acp/server.py:461 |
| `src/qwenpaw/agents/skills/docx-en/scripts/accept_changes.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/accept_changes.py:126 |
| `src/qwenpaw/agents/skills/docx-en/scripts/comment.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/comment.py:367 |
| `src/qwenpaw/agents/skills/docx-en/scripts/merge_runs.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/merge_runs.py:309 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/soffice.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/office/soffice.py:228 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/validate.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/office/validate.py:172 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/validators/base.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/office/validators/base.py:874 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/validators/docx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/office/validators/docx.py:468 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/validators/pptx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/office/validators/pptx.py:440 |
| `src/qwenpaw/agents/skills/docx-en/scripts/office/validators/redlining.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-en/scripts/office/validators/redlining.py:298 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/accept_changes.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/accept_changes.py:126 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/comment.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/comment.py:367 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/merge_runs.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/merge_runs.py:309 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/soffice.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/office/soffice.py:228 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/validate.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/office/validate.py:172 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/base.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/base.py:874 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/docx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/docx.py:468 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/pptx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/pptx.py:440 |
| `src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/redlining.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/redlining.py:298 |
| `src/qwenpaw/agents/skills/make-skill-en/scripts/create_plan.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/make-skill-en/scripts/create_plan.py:578 |
| `src/qwenpaw/agents/skills/make-skill-en/scripts/init_draft.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/make-skill-en/scripts/init_draft.py:106 |
| `src/qwenpaw/agents/skills/make-skill-en/scripts/publish_skill.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/make-skill-en/scripts/publish_skill.py:206 |
| `src/qwenpaw/agents/skills/make-skill-en/scripts/validate_skill.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/make-skill-en/scripts/validate_skill.py:568 |
| `src/qwenpaw/agents/skills/make-skill-zh/scripts/create_plan.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/make-skill-zh/scripts/create_plan.py:578 |
| `src/qwenpaw/agents/skills/make-skill-zh/scripts/init_draft.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/make-skill-zh/scripts/init_draft.py:106 |
| `src/qwenpaw/agents/skills/make-skill-zh/scripts/publish_skill.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/make-skill-zh/scripts/publish_skill.py:206 |
| `src/qwenpaw/agents/skills/make-skill-zh/scripts/validate_skill.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/make-skill-zh/scripts/validate_skill.py:568 |
| `src/qwenpaw/agents/skills/pdf-en/scripts/check_bounding_boxes.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-en/scripts/check_bounding_boxes.py:58 |
| `src/qwenpaw/agents/skills/pdf-en/scripts/convert_pdf_to_images.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-en/scripts/convert_pdf_to_images.py:27 |
| `src/qwenpaw/agents/skills/pdf-en/scripts/create_validation_image.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-en/scripts/create_validation_image.py:29 |
| `src/qwenpaw/agents/skills/pdf-en/scripts/extract_form_field_info.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-en/scripts/extract_form_field_info.py:118 |
| `src/qwenpaw/agents/skills/pdf-en/scripts/extract_form_structure.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-en/scripts/extract_form_structure.py:114 |
| `src/qwenpaw/agents/skills/pdf-en/scripts/fill_fillable_fields.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-en/scripts/fill_fillable_fields.py:90 |
| `src/qwenpaw/agents/skills/pdf-en/scripts/fill_pdf_form_with_annotations.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-en/scripts/fill_pdf_form_with_annotations.py:99 |
| `src/qwenpaw/agents/skills/pdf-zh/scripts/check_bounding_boxes.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-zh/scripts/check_bounding_boxes.py:58 |
| `src/qwenpaw/agents/skills/pdf-zh/scripts/convert_pdf_to_images.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-zh/scripts/convert_pdf_to_images.py:27 |
| `src/qwenpaw/agents/skills/pdf-zh/scripts/create_validation_image.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-zh/scripts/create_validation_image.py:29 |
| `src/qwenpaw/agents/skills/pdf-zh/scripts/extract_form_field_info.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-zh/scripts/extract_form_field_info.py:118 |
| `src/qwenpaw/agents/skills/pdf-zh/scripts/extract_form_structure.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-zh/scripts/extract_form_structure.py:114 |
| `src/qwenpaw/agents/skills/pdf-zh/scripts/fill_fillable_fields.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-zh/scripts/fill_fillable_fields.py:90 |
| `src/qwenpaw/agents/skills/pdf-zh/scripts/fill_pdf_form_with_annotations.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pdf-zh/scripts/fill_pdf_form_with_annotations.py:99 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/add_slide.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/add_slide.py:366 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/clean.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/clean.py:285 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/soffice.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/office/soffice.py:228 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/validate.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/office/validate.py:172 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/base.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/base.py:874 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/docx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/docx.py:468 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/pptx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/pptx.py:440 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/redlining.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/redlining.py:298 |
| `src/qwenpaw/agents/skills/pptx-en/scripts/thumbnail.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-en/scripts/thumbnail.py:331 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/add_slide.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/add_slide.py:366 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/clean.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/clean.py:285 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/soffice.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/office/soffice.py:228 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/validate.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/office/validate.py:172 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/base.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/base.py:874 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/docx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/docx.py:468 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/pptx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/pptx.py:440 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/redlining.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/redlining.py:298 |
| `src/qwenpaw/agents/skills/pptx-zh/scripts/thumbnail.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/pptx-zh/scripts/thumbnail.py:331 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/soffice.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-en/scripts/office/soffice.py:228 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/validate.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-en/scripts/office/validate.py:172 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/base.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/base.py:874 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/docx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/docx.py:468 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/pptx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/pptx.py:440 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/redlining.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/redlining.py:298 |
| `src/qwenpaw/agents/skills/xlsx-en/scripts/recalc.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-en/scripts/recalc.py:309 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/soffice.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-zh/scripts/office/soffice.py:228 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validate.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validate.py:172 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/base.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/base.py:874 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/docx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/docx.py:468 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/pptx.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/pptx.py:440 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/redlining.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/redlining.py:298 |
| `src/qwenpaw/agents/skills/xlsx-zh/scripts/recalc.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/agents/skills/xlsx-zh/scripts/recalc.py:309 |
| `src/qwenpaw/agents/tools/deprecated_browser/browser_control.py` | server | `.listen(` at src/qwenpaw/agents/tools/deprecated_browser/browser_control.py:1131 |
| `src/qwenpaw/app/_app.py` | server | `FastAPI(` at src/qwenpaw/app/_app.py:917 |
| `src/qwenpaw/app/chats/legacy_cleanup.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/app/chats/legacy_cleanup.py:276 |
| `src/qwenpaw/backup/_ops/sqlite_snapshot.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/backup/_ops/sqlite_snapshot.py:161 |
| `src/qwenpaw/channel_protocol/shared_worker.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/channel_protocol/shared_worker.py:408 |
| `src/qwenpaw/cli/app_cmd.py` | server | `uvicorn.run` at src/qwenpaw/cli/app_cmd.py:204 |
| `src/qwenpaw/cli/channels_cmd.py` | server | `FastAPI(` at src/qwenpaw/cli/channels_cmd.py:657 |
| `src/qwenpaw/cli/plugin_session.py` | server | `FastAPI(` at src/qwenpaw/cli/plugin_session.py:88 |
| `src/qwenpaw/hub/control_app.py` | server | `FastAPI(` at src/qwenpaw/hub/control_app.py:277 |
| `src/qwenpaw/hub/model_service/listener.py` | server | `FastAPI(` at src/qwenpaw/hub/model_service/listener.py:32 |
| `src/qwenpaw/hub/process_isolation.py` | server | `.listen(` at src/qwenpaw/hub/process_isolation.py:497 |
| `src/qwenpaw/hub/windows_reverse_tunnel.py` | server | `.listen(` at src/qwenpaw/hub/windows_reverse_tunnel.py:101 |
| `src/qwenpaw/hub/windows_runtime_bridge.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/hub/windows_runtime_bridge.py:47 |
| `src/qwenpaw/modes/coding/_worker.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/modes/coding/_worker.py:159 |
| `src/qwenpaw/plugins/check.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/plugins/check.py:310 |
| `src/qwenpaw/plugins/dependency_recovery.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/plugins/dependency_recovery.py:384 |
| `src/qwenpaw/plugins/dependency_worker.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/plugins/dependency_worker.py:218 |
| `src/qwenpaw/plugins/execution/worker.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/plugins/execution/worker.py:596 |
| `src/qwenpaw/plugins/testing.py` | server | `FastAPI(` at src/qwenpaw/plugins/testing.py:284 |
| `src/qwenpaw/providers/oauth/chatgpt.py` | server | `HTTPServer(` at src/qwenpaw/providers/oauth/chatgpt.py:188 |
| `src/qwenpaw/tauri/cli_entry.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/tauri/cli_entry.py:33 |
| `src/qwenpaw/tauri/entry.py` | cli | `if __name__ == "__main__"` at src/qwenpaw/tauri/entry.py:440 |
| `src/qwenpaw/utils/port.py` | server | `.listen(` at src/qwenpaw/utils/port.py:88 |

### Every dependency

| Dependency | Declared | Used by | Rust | Fit | Note |
| --- | --- | --- | --- | --- | --- |
| `fastapi` (also `starlette`) | no | 24 | - | none | Web framework: keep the app in Python. |
| `uvicorn` | yes | 5 | axum | none | a server is an application rewrite, not a port |
| `agentscope` | yes | 62 | ? | unknown |  |
| `defusedxml` | no | 16 | ? | unknown |  |
| `psutil` | yes | 13 | ? | unknown |  |
| `packaging` | yes | 12 | ? | unknown |  |
| `jsonschema` | yes | 5 | ? | unknown |  |
| `dashscope` | no | 4 | ? | unknown |  |
| `markdown-it` | no | 4 | ? | unknown |  |
| `oss2` | no | 4 | ? | unknown |  |
| `pdf2image` | no | 4 | ? | unknown |  |
| `reme` | no | 4 | ? | unknown |  |
| `anthropic` | no | 3 | ? | unknown |  |
| `apscheduler` | yes | 3 | ? | unknown |  |
| `filelock` | yes | 3 | ? | unknown |  |
| `frontmatter` | no | 3 | ? | unknown |  |
| `json-repair` | yes | 3 | ? | unknown |  |
| `openai` | yes | 3 | ? | unknown |  |
| `alibabacloud-tea-openapi` | yes | 2 | ? | unknown |  |
| `alibabacloud-tea-util` | yes | 2 | ? | unknown |  |
| `certifi` | yes | 2 | ? | unknown |  |
| `dotenv` | no | 2 | ? | unknown |  |
| `google` | no | 2 | ? | unknown |  |
| `langfuse` | no | 2 | ? | unknown |  |
| `openpyxl` | no | 2 | ? | unknown |  |
| `pdfplumber` | no | 2 | ? | unknown |  |
| `pypdf` | no | 2 | ? | unknown |  |
| `referencing` | yes | 2 | ? | unknown |  |
| `textual` | yes | 2 | ? | unknown |  |
| `yarl` | no | 2 | ? | unknown |  |
| `aibot` | no | 1 | ? | unknown |  |
| `alibabacloud-credentials` | yes | 1 | ? | unknown |  |
| `alibabacloud-dingtalk` | no | 1 | ? | unknown |  |
| `audioop-lts` | no | 1 | ? | unknown |  |
| `context-manager` | no | 1 | ? | unknown |  |
| `crypto` | no | 1 | ? | unknown |  |
| `cv2` | no | 1 | ? | unknown |  |
| `darabonba` | no | 1 | ? | unknown |  |
| `dashscope-realtime` | no | 1 | ? | unknown |  |
| `dingtalk-stream` | no | 1 | ? | unknown |  |
| `download-types` | no | 1 | ? | unknown |  |
| `easyocr` | no | 1 | ? | unknown |  |
| `fiona` | no | 1 | ? | unknown |  |
| `geopandas` | no | 1 | ? | unknown |  |
| `httpx-sse` | no | 1 | ? | unknown |  |
| `huggingface-hub` | no | 1 | ? | unknown |  |
| `imap-tools` | yes | 1 | ? | unknown |  |
| `jsonschema-specifications` | yes | 1 | ? | unknown |  |
| `keyring` | yes | 1 | ? | unknown |  |
| `lark-oapi` | no | 1 | ? | unknown |  |
| `librosa` | no | 1 | ? | unknown |  |
| `linkify-it` | no | 1 | ? | unknown |  |
| `livekit` | no | 1 | ? | unknown |  |
| `model-types` | no | 1 | ? | unknown |  |
| `modelscope-hub` | no | 1 | ? | unknown |  |
| `mpl-toolkits` | no | 1 | ? | unknown |  |
| `msal` | no | 1 | ? | unknown |  |
| `mss` | yes | 1 | ? | unknown |  |
| `multidict` | no | 1 | ? | unknown |  |
| `nbformat` | no | 1 | ? | unknown |  |
| `nio` | no | 1 | ? | unknown |  |
| `opencc` | no | 1 | ? | unknown |  |
| `paho` | no | 1 | ? | unknown |  |
| `pkg-resources` | no | 1 | ? | unknown |  |
| `pyinstaller` | no | 1 | ? | unknown |  |
| `pypdfium2` | no | 1 | ? | unknown |  |
| `pyside6` | no | 1 | ? | unknown |  |
| `pyvoip` | no | 1 | ? | unknown |  |
| `qoder-agent-sdk` | no | 1 | ? | unknown |  |
| `questionary` | yes | 1 | ? | unknown |  |
| `resvg-py` | no | 1 | ? | unknown |  |
| `runtime-release` | no | 1 | ? | unknown |  |
| `segno` | yes | 1 | ? | unknown |  |
| `shortuuid` | yes | 1 | ? | unknown |  |
| `slack-bolt` | no | 1 | ? | unknown |  |
| `slack-sdk` | no | 1 | ? | unknown |  |
| `tea` | no | 1 | ? | unknown |  |
| `tree-sitter` | no | 1 | ? | unknown |  |
| `tree-sitter-bash` | no | 1 | ? | unknown |  |
| `trimesh` | no | 1 | ? | unknown |  |
| `twilio` | no | 1 | ? | unknown |  |
| `typesafe-sdk` | no | 1 | ? | unknown |  |
| `watchfiles` | yes | 1 | ? | unknown |  |
| `wcmatch` | yes | 1 | ? | unknown |  |
| `webview` | no | 1 | ? | unknown |  |
| `whisper` | no | 1 | ? | unknown |  |
| `agent-client-protocol` | yes | 0 | ? | unknown |  |
| `google-genai` | yes | 0 | ? | unknown |  |
| `markdown-it-py` | yes | 0 | ? | unknown |  |
| `mcp` | yes | 0 | ? | unknown |  |
| `onnxruntime` | yes | 0 | ? | unknown |  |
| `playwright` | yes | 0 | ? | unknown |  |
| `python-dotenv` | yes | 0 | ? | unknown |  |
| `python-socks` | yes | 0 | ? | unknown |  |
| `pywebview` | yes | 0 | ? | unknown |  |
| `pywinpty` | yes | 0 | ? | unknown |  |
| `reme-ai` | yes | 0 | ? | unknown |  |
| `reme-auto-fin` | yes | 0 | ? | unknown |  |
| `reme-daily-paper` | yes | 0 | ? | unknown |  |
| `tzdata` | yes | 0 | ? | unknown |  |
| `pydantic` | no | 46 | serde, garde | partial | Validation errors will differ. |
| `pillow` (also `pil`) | yes | 21 | image | partial |  |
| `pyyaml` (also `yaml`) | yes | 14 | serde_yaml_ng, saphyr | partial | Round-tripping comments is not covered. |
| `lxml` | no | 6 | quick-xml, scraper | partial |  |
| `numpy` | no | 5 | ndarray | partial | Broadcasting and dtype rules differ; check numerics. |
| `cryptography` | yes | 4 | ring, RustCrypto crates | partial |  |
| `anyio` | yes | 2 | tokio | partial |  |
| `imageio-ffmpeg` | no | 1 | ffmpeg-next | partial | Binds the C libraries. For pure Rust, remade-ffmpeg covers a subset of codecs (and has an ffmpeg-compatible CLI): check its codec table. |
| `matplotlib` | no | 1 | plotters | partial |  |
| `pandas` | no | 1 | polars | partial | Different API; port by behavior, not by call. |
| `psycopg` | no | 1 | sqlx | partial | ORM layers port by hand. |
| `httpx` (also `aiohttp`, `requests`) | yes | 64 | reqwest | good |  |
| `websockets` (also `websocket`) | yes | 7 | tokio-tungstenite | good |  |
| `click` | yes | 6 | clap | good |  |
| `aiofiles` | yes | 4 | tokio::fs | good |  |
| `rich` | no | 3 | owo-colors, anstream | good |  |
| `pyjwt` (also `jwt`) | yes | 2 | jsonwebtoken | good |  |
| `google.protobuf` | no | 1 | prost | good |  |
| `orjson` | yes | 0 | serde_json | good |  |

### Pieces, in port order

- wave 0: `e2e/config/` (190 lines)
- wave 0: `e2e/mocks/` (922 lines)
- wave 0: `e2e/pages/` (7426 lines)
- wave 0: `e2e/utils/` (602 lines)
- wave 0: `packages/qwenpawmail-mcp/src/qwenpawmail_mcp/` (3561 lines)
- wave 0: `plugins/` (1 line)
- wave 0: `plugins/apps/qwenpaw-creator/` (1 line)
- wave 0: `plugins/apps/qwenpaw-creator/backend/domain/` (348 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/models/image/` (3483 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/models/video_backends/` (1462 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/schemas/` (1306 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/scripts/` (1274 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/media/` (4448 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/media_files/` (32082 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/observability/` (1373 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/project_files/prompts/` (13 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/render_review/` (2776 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/run_review/` (4013 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/run_review/objective/` (1571 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/runtime_files/` (10447 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/source_analysis/` (2877 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/validators/` (217 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/web_grounding/`, `plugins/apps/qwenpaw-creator/backend/services/web_grounding/providers/`, tangled: one piece (4986 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/services/workspace/` (370 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/utils/` (846 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/vendor/` (1 line)
- wave 0: `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/` (1043 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/renderers/` (1636 lines)
- wave 0: `plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/video_memory/` (2124 lines)
- wave 0: `plugins/apps/qwenpaw-creator/e2e/` (7 lines)
- wave 0: `plugins/apps/qwenpaw-creator/e2e/pages/` (129 lines)
- wave 0: `plugins/apps/qwenpaw-creator/e2e/utils/` (376 lines)
- wave 0: `plugins/apps/qwenpaw-creator/scripts/` (835 lines)
- wave 0: `plugins/apps/qwenpaw-data/` (1 line)
- wave 0: `plugins/apps/qwenpaw-data/backend/bridge/` (1282 lines)
- wave 0: `plugins/apps/qwenpaw-data/docker/seed/` (228 lines)
- wave 0: `plugins/apps/qwenpaw-data/scripts/` (260 lines)
- wave 0: `plugins/bundle/chrome/assets/scripts/` (591 lines)
- wave 0: `plugins/bundle/chrome/transport/` (17 lines)
- wave 0: `plugins/bundle/cloudpaw/modules/` (1 line)
- wave 0: `plugins/bundle/cloudpaw/modules/a2a/` (580 lines)
- wave 0: `plugins/bundle/cloudpaw/prompts/` (474 lines)
- wave 0: `plugins/bundle/cloudpaw/skills/terraform-cli-setup/scripts/` (186 lines)
- wave 0: `plugins/bundle/qwenpaw-openui/` (57 lines)
- wave 0: `plugins/channel/qq/qwenpaw_channel_qq/cards/` (247 lines)
- wave 0: `plugins/channel/telegram/qwenpaw_channel_telegram/cards/` (198 lines)
- wave 0: `plugins/channel/wecom/qwenpaw_channel_wecom/cards/` (196 lines)
- wave 0: `plugins/harness/_shared/` (45 lines)
- wave 0: `plugins/memory/` (1 line)
- wave 0: `plugins/protocol/` (1 line)
- wave 0: `plugins/provider/` (1 line)
- wave 0: `scripts/github/` (268 lines)
- wave 0: `scripts/model_catalog/` (219 lines)
- wave 0: `scripts/pack-tauri/` (1136 lines)
- wave 0: `scripts/verify/` (1153 lines)
- wave 0: `src/qwenpaw/agents/context/visual_compression/` (91 lines)
- wave 0: `src/qwenpaw/agents/skills/` (1 line)
- wave 0: `src/qwenpaw/agents/skills/docx-en/scripts/` (647 lines)
- wave 0: `src/qwenpaw/agents/skills/docx-en/scripts/office/helpers/` (357 lines)
- wave 0: `src/qwenpaw/agents/skills/docx-en/scripts/office/validators/` (1717 lines)
- wave 0: `src/qwenpaw/agents/skills/docx-zh/scripts/` (647 lines)
- wave 0: `src/qwenpaw/agents/skills/docx-zh/scripts/office/helpers/` (357 lines)
- wave 0: `src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/` (1717 lines)
- wave 0: `src/qwenpaw/agents/skills/make-skill-en/scripts/` (1362 lines)
- wave 0: `src/qwenpaw/agents/skills/make-skill-zh/scripts/` (1362 lines)
- wave 0: `src/qwenpaw/agents/skills/pdf-en/scripts/` (461 lines)
- wave 0: `src/qwenpaw/agents/skills/pdf-zh/scripts/` (461 lines)
- wave 0: `src/qwenpaw/agents/skills/pptx-en/scripts/` (792 lines)
- wave 0: `src/qwenpaw/agents/skills/pptx-en/scripts/office/helpers/` (357 lines)
- wave 0: `src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/` (1717 lines)
- wave 0: `src/qwenpaw/agents/skills/pptx-zh/scripts/` (792 lines)
- wave 0: `src/qwenpaw/agents/skills/pptx-zh/scripts/office/helpers/` (357 lines)
- wave 0: `src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/` (1717 lines)
- wave 0: `src/qwenpaw/agents/skills/xlsx-en/scripts/office/helpers/` (357 lines)
- wave 0: `src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/` (1717 lines)
- wave 0: `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/helpers/` (357 lines)
- wave 0: `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/` (1717 lines)
- wave 0: `src/qwenpaw/app/computer_use/` (251 lines)
- wave 0: `src/qwenpaw/browser/control_link/injected/` (11 lines)
- wave 0: `src/qwenpaw/browser/governance/` (12 lines)
- wave 0: `src/qwenpaw/drivers/handlers/` (1 line)
- wave 0: `src/qwenpaw/providers/adapters/` (837 lines)
- wave 0: `src/qwenpaw/user_assets/` (180 lines)
- wave 1: `plugins/apps/qwenpaw-creator/backend/services/project_files/` (20621 lines)
- wave 1: `src/qwenpaw/agents/context/visual_compression/rendering/` (794 lines)
- wave 1: `src/qwenpaw/agents/skills/docx-en/scripts/office/` (325 lines)
- wave 1: `src/qwenpaw/agents/skills/docx-zh/scripts/office/` (325 lines)
- wave 1: `src/qwenpaw/agents/skills/pptx-en/scripts/office/` (325 lines)
- wave 1: `src/qwenpaw/agents/skills/pptx-zh/scripts/office/` (325 lines)
- wave 1: `src/qwenpaw/agents/skills/xlsx-en/scripts/office/` (325 lines)
- wave 1: `src/qwenpaw/agents/skills/xlsx-zh/scripts/office/` (325 lines)
- wave 2: `src/qwenpaw/`, `src/qwenpaw/_compat/`, `src/qwenpaw/agent_stats/`, `src/qwenpaw/agents/`, `src/qwenpaw/agents/acp/`, `src/qwenpaw/agents/context/`, `src/qwenpaw/agents/context/scroll/`, `src/qwenpaw/agents/context/visual_compression/pipeline/`, `src/qwenpaw/agents/context/visual_compression/runtime/`, `src/qwenpaw/agents/memory/`, `src/qwenpaw/agents/memory/proactive/`, `src/qwenpaw/agents/skill_system/`, `src/qwenpaw/agents/tools/`, `src/qwenpaw/agents/tools/deprecated_browser/`, `src/qwenpaw/agents/tools/websearch/`, `src/qwenpaw/agents/utils/`, `src/qwenpaw/app/`, `src/qwenpaw/app/app_services/`, `src/qwenpaw/app/approvals/`, `src/qwenpaw/app/channels/`, `src/qwenpaw/app/chats/`, `src/qwenpaw/app/chats/repo/`, `src/qwenpaw/app/crons/`, `src/qwenpaw/app/crons/repo/`, `src/qwenpaw/app/mail/`, `src/qwenpaw/app/mcp/`, `src/qwenpaw/app/routers/`, `src/qwenpaw/app/workspace/`, `src/qwenpaw/backup/`, `src/qwenpaw/backup/_ops/`, `src/qwenpaw/backup/_utils/`, `src/qwenpaw/backup/_utils/signing/`, `src/qwenpaw/browser/`, `src/qwenpaw/browser/control_link/`, `src/qwenpaw/browser/control_link/cdp/`, `src/qwenpaw/browser/control_link/chrome/`, `src/qwenpaw/browser/control_link/playwright/`, `src/qwenpaw/browser/execution/`, `src/qwenpaw/browser/runtime/`, `src/qwenpaw/browser/runtime/observation/`, `src/qwenpaw/browser/sdk/`, `src/qwenpaw/browser/telemetry/`, `src/qwenpaw/channel_protocol/`, `src/qwenpaw/checkpoints/`, `src/qwenpaw/cli/`, `src/qwenpaw/cli/tui/`, `src/qwenpaw/cli/tui/transport/`, `src/qwenpaw/cli/tui/widgets/`, `src/qwenpaw/config/`, `src/qwenpaw/drivers/`, `src/qwenpaw/drivers/adapters/`, `src/qwenpaw/drivers/credentials/`, `src/qwenpaw/envs/`, `src/qwenpaw/governance/`, `src/qwenpaw/hooks/`, `src/qwenpaw/hooks/bootstrap/`, `src/qwenpaw/hooks/cron/`, `src/qwenpaw/hooks/error/`, `src/qwenpaw/hooks/observability/`, `src/qwenpaw/hooks/request_setup/`, `src/qwenpaw/hooks/session/`, `src/qwenpaw/hooks/skill_env/`, `src/qwenpaw/hub/`, `src/qwenpaw/hub/model_service/`, `src/qwenpaw/loop/`, `src/qwenpaw/loop/gates/`, `src/qwenpaw/market/`, `src/qwenpaw/market/providers/`, `src/qwenpaw/memory/`, `src/qwenpaw/modes/`, `src/qwenpaw/modes/advisor/`, `src/qwenpaw/modes/coding/`, `src/qwenpaw/modes/custom_loop/`, `src/qwenpaw/modes/default/`, `src/qwenpaw/modes/goal/`, `src/qwenpaw/modes/mission/`, `src/qwenpaw/observability/`, `src/qwenpaw/pawapp/`, `src/qwenpaw/plugins/`, `src/qwenpaw/plugins/execution/`, `src/qwenpaw/portability/`, `src/qwenpaw/portability/providers/`, `src/qwenpaw/providers/`, `src/qwenpaw/providers/oauth/`, `src/qwenpaw/providers/services/`, `src/qwenpaw/remote_access/`, `src/qwenpaw/runtime/`, `src/qwenpaw/runtime/backends/`, `src/qwenpaw/runtime/commands/`, `src/qwenpaw/runtime/commands/control/`, `src/qwenpaw/sandbox/`, `src/qwenpaw/security/`, `src/qwenpaw/security/skill_scanner/`, `src/qwenpaw/security/skill_scanner/analyzers/`, `src/qwenpaw/security/tool_guard/`, `src/qwenpaw/security/tool_guard/guardians/`, `src/qwenpaw/services/`, `src/qwenpaw/tauri/`, `src/qwenpaw/token_usage/`, `src/qwenpaw/tool_calls/`, `src/qwenpaw/utils/`, tangled: one piece (336745 lines)
- wave 2: `src/qwenpaw/agents/skills/xlsx-en/scripts/` (252 lines)
- wave 2: `src/qwenpaw/agents/skills/xlsx-zh/scripts/` (252 lines)
- wave 3: `plugins/apps/agent-kanban/backend/` (1044 lines)
- wave 3: `plugins/apps/qwenpaw-creator/backend/api/` (12314 lines)
- wave 3: `plugins/apps/qwenpaw-creator/backend/models/` (10348 lines)
- wave 3: `plugins/apps/qwenpaw-creator/backend/services/` (3987 lines)
- wave 3: `plugins/apps/qwenpaw-creator/backend/services/file_agent_runtime/prompts/` (581 lines)
- wave 3: `plugins/apps/qwenpaw-creator/backend/services/media_files/live_operation/` (2973 lines)
- wave 3: `plugins/apps/qwenpaw-data/backend/` (2474 lines)
- wave 3: `plugins/bundle/chrome/`, `plugins/bundle/chrome/api/`, tangled: one piece (1023 lines)
- wave 3: `plugins/bundle/cloudpaw/routers/` (593 lines)
- wave 3: `plugins/bundle/cloudpaw/tools/` (1253 lines)
- wave 3: `plugins/bundle/computer-use/computer_use/`, `plugins/bundle/computer-use/computer_use/transport/`, tangled: one piece (2599 lines)
- wave 3: `plugins/bundle/omp_workflows/shared/` (715 lines)
- wave 3: `plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/` (1438 lines)
- wave 3: `plugins/channel/azure_bot/qwenpaw_channel_azure_bot/` (1272 lines)
- wave 3: `plugins/channel/dingtalk/qwenpaw_channel_dingtalk/` (4983 lines)
- wave 3: `plugins/channel/discord/qwenpaw_channel_discord/` (955 lines)
- wave 3: `plugins/channel/feishu/qwenpaw_channel_feishu/` (3331 lines)
- wave 3: `plugins/channel/imessage/qwenpaw_channel_imessage/` (710 lines)
- wave 3: `plugins/channel/matrix/qwenpaw_channel_matrix/` (3585 lines)
- wave 3: `plugins/channel/mattermost/qwenpaw_channel_mattermost/` (880 lines)
- wave 3: `plugins/channel/mqtt/qwenpaw_channel_mqtt/` (489 lines)
- wave 3: `plugins/channel/onebot/qwenpaw_channel_onebot/` (2227 lines)
- wave 3: `plugins/channel/qq/qwenpaw_channel_qq/` (2715 lines)
- wave 3: `plugins/channel/sip/qwenpaw_channel_sip/` (2324 lines)
- wave 3: `plugins/channel/slack/qwenpaw_channel_slack/` (2399 lines)
- wave 3: `plugins/channel/telegram/qwenpaw_channel_telegram/` (1874 lines)
- wave 3: `plugins/channel/wechat/qwenpaw_channel_wechat/` (1722 lines)
- wave 3: `plugins/channel/wecom/qwenpaw_channel_wecom/` (2485 lines)
- wave 3: `plugins/channel/xiaoyi/qwenpaw_channel_xiaoyi/` (1661 lines)
- wave 3: `plugins/channel/yuanbao/qwenpaw_channel_yuanbao/` (2889 lines)
- wave 3: `plugins/harness/codex/` (2060 lines)
- wave 3: `plugins/harness/qoder/` (1482 lines)
- wave 3: `plugins/hub/aliyun-hub/` (10 lines)
- wave 3: `plugins/hub/clawhub-hub/` (10 lines)
- wave 3: `plugins/hub/modelscope-hub/` (10 lines)
- wave 3: `plugins/hub/qwenpaw-hub/` (10 lines)
- wave 3: `plugins/memory/adbpg/` (25 lines)
- wave 3: `plugins/memory/adbpg/backend/` (503 lines)
- wave 3: `plugins/memory/openviking/backend/` (855 lines)
- wave 3: `plugins/memory/powercontext/` (29 lines)
- wave 3: `plugins/memory/powercontext/backend/` (863 lines)
- wave 3: `plugins/middleware-demo/thinking-log-middleware/` (49 lines)
- wave 3: `plugins/middleware-demo/tracing-middleware/` (58 lines)
- wave 3: `plugins/protocol/mcp/` (2877 lines)
- wave 3: `plugins/provider/local-llamacpp/` (3775 lines)
- wave 3: `plugins/tool/gpt-image2/` (556 lines)
- wave 3: `plugins/tool/qwen-image/` (716 lines)
- wave 3: `plugins/tool/wan27/` (936 lines)
- wave 3: `plugins/transcription/local-whisper/` (65 lines)
- wave 3: `scripts/` (3907 lines)
- wave 3: `scripts/channel_isolation/` (60 lines)
- wave 3: `scripts/pack/` (2346 lines)
- wave 3: `scripts/review-bot/` (1465 lines)
- wave 3: `scripts/startup_profile/` (432 lines)
- wave 3: `src/qwenpaw/agents/hooks/` (89 lines)
- wave 3: `src/qwenpaw/app/channels/console/` (779 lines)
- wave 3: `src/qwenpaw/plugins/templates/channel/` (44 lines)
- wave 3: `src/qwenpaw/plugins/templates/hello/` (82 lines)
- wave 3: `src/qwenpaw/services/workspace_manager/` (117 lines)
- wave 3: `src/qwenpaw/tunnel/` (338 lines)
- wave 4: `plugins/apps/qwenpaw-creator/backend/services/file_agent_runtime/` (20994 lines)
- wave 4: `plugins/bundle/cloudpaw/` (1775 lines)
- wave 4: `plugins/bundle/computer-use/` (132 lines)
- wave 4: `plugins/bundle/omp_workflows/autopilot/` (461 lines)
- wave 4: `plugins/bundle/omp_workflows/ralph/` (293 lines)
- wave 4: `plugins/bundle/omp_workflows/team/` (426 lines)
- wave 4: `plugins/bundle/omp_workflows/ultraqa/` (293 lines)
- wave 4: `plugins/bundle/omp_workflows/ultrawork/` (235 lines)
- wave 4: `plugins/bundle/qwenpaw-pet/` (1531 lines)
- wave 4: `plugins/channel/voice/qwenpaw_channel_voice/` (1962 lines)
- wave 4: `plugins/memory/openviking/` (29 lines)
- wave 5: `plugins/apps/qwenpaw-creator/backend/` (645 lines)
- wave 5: `plugins/bundle/omp_workflows/` (27 lines)

### Decisions for the user

**D1** (shape): The app is a server, entered through qwenpaw (qwenpaw.cli.main:cli), copaw (qwenpaw.cli.main:cli), qwenpawmail-mcp (qwenpawmail_mcp.__main__:main), packages/qwenpawmail-mcp/src/qwenpawmail_mcp/__main__.py, plugins/apps/qwenpaw-creator/backend/dev_main.py, plugins/apps/qwenpaw-creator/backend/scripts/continuity_audit.py, plugins/apps/qwenpaw-creator/backend/scripts/elide_stored_project_snapshots.py, plugins/apps/qwenpaw-creator/backend/scripts/recover_completed_r2v_materialization.py, plugins/apps/qwenpaw-creator/backend/scripts/seed_demo_projects.py, plugins/apps/qwenpaw-creator/backend/scripts/smoke_web_grounding.py, plugins/apps/qwenpaw-creator/backend/services/media_files/motion_engine.py, plugins/apps/qwenpaw-creator/scripts/build_example_archive.py, plugins/apps/qwenpaw-creator/scripts/dev_watch.py, plugins/apps/qwenpaw-data/backend/service_entry.py, plugins/apps/qwenpaw-data/docker/seed/seed.py, plugins/apps/qwenpaw-data/scripts/check-runtime.py, plugins/apps/qwenpaw-data/scripts/verify-data-console.py, plugins/bundle/chrome/assets/scripts/nm_host.py, plugins/bundle/cloudpaw/skills/terraform-cli-setup/scripts/setup_terraform.py, plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/__main__.py, plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/app.py, plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/cli.py, plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/server.py, plugins/provider/local-llamacpp/llamacpp.py, plugins/provider/local-llamacpp/workers.py, scripts/channel_isolation/sync_shared_channel_descriptors.py, scripts/check_channel_contracts.py, scripts/check_plugin_sdk_artifacts.py, scripts/cleanup_legacy_sessions.py, scripts/cleanup_windows_sandbox.py, scripts/gen_browser_manual.py, scripts/github/real_behavior_proof_check.py, scripts/pack-tauri/generate_update_manifest.py, scripts/pack-tauri/stage_channel_runtime.py, scripts/pack-tauri/stage_node_runtime.py, scripts/pack-tauri/stage_python_runtime.py, scripts/pack-tauri/verify_optional_audio.py, scripts/pack/build_common.py, scripts/pack/check_plugin_versions.py, scripts/pack/generate_oss_metadata.py, scripts/pack/generate_plugin_metadata.py, scripts/pack/merge_plugin_index.py, scripts/pack/migrate_legacy_harnesses.py, scripts/pack/patch_main_index.py, scripts/pack/sync_harness_helpers.py, scripts/pack/validate_channel_contracts.py, scripts/pack/verify_desktop_artifacts.py, scripts/piccolo_runtime.py, scripts/review-bot/review_runner.py, scripts/review-bot/setup_review_workspace.py, scripts/run_tests.py, scripts/startup_profile/analyze.py, scripts/startup_profile/tracer.py, scripts/verify/desktop_verify.py, scripts/verify/verify_tauri_linux.py, src/qwenpaw/__main__.py, src/qwenpaw/agents/acp/server.py, src/qwenpaw/agents/skills/docx-en/scripts/accept_changes.py, src/qwenpaw/agents/skills/docx-en/scripts/comment.py, src/qwenpaw/agents/skills/docx-en/scripts/merge_runs.py, src/qwenpaw/agents/skills/docx-en/scripts/office/soffice.py, src/qwenpaw/agents/skills/docx-en/scripts/office/validate.py, src/qwenpaw/agents/skills/docx-en/scripts/office/validators/base.py, src/qwenpaw/agents/skills/docx-en/scripts/office/validators/docx.py, src/qwenpaw/agents/skills/docx-en/scripts/office/validators/pptx.py, src/qwenpaw/agents/skills/docx-en/scripts/office/validators/redlining.py, src/qwenpaw/agents/skills/docx-zh/scripts/accept_changes.py, src/qwenpaw/agents/skills/docx-zh/scripts/comment.py, src/qwenpaw/agents/skills/docx-zh/scripts/merge_runs.py, src/qwenpaw/agents/skills/docx-zh/scripts/office/soffice.py, src/qwenpaw/agents/skills/docx-zh/scripts/office/validate.py, src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/base.py, src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/docx.py, src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/pptx.py, src/qwenpaw/agents/skills/docx-zh/scripts/office/validators/redlining.py, src/qwenpaw/agents/skills/make-skill-en/scripts/create_plan.py, src/qwenpaw/agents/skills/make-skill-en/scripts/init_draft.py, src/qwenpaw/agents/skills/make-skill-en/scripts/publish_skill.py, src/qwenpaw/agents/skills/make-skill-en/scripts/validate_skill.py, src/qwenpaw/agents/skills/make-skill-zh/scripts/create_plan.py, src/qwenpaw/agents/skills/make-skill-zh/scripts/init_draft.py, src/qwenpaw/agents/skills/make-skill-zh/scripts/publish_skill.py, src/qwenpaw/agents/skills/make-skill-zh/scripts/validate_skill.py, src/qwenpaw/agents/skills/pdf-en/scripts/check_bounding_boxes.py, src/qwenpaw/agents/skills/pdf-en/scripts/convert_pdf_to_images.py, src/qwenpaw/agents/skills/pdf-en/scripts/create_validation_image.py, src/qwenpaw/agents/skills/pdf-en/scripts/extract_form_field_info.py, src/qwenpaw/agents/skills/pdf-en/scripts/extract_form_structure.py, src/qwenpaw/agents/skills/pdf-en/scripts/fill_fillable_fields.py, src/qwenpaw/agents/skills/pdf-en/scripts/fill_pdf_form_with_annotations.py, src/qwenpaw/agents/skills/pdf-zh/scripts/check_bounding_boxes.py, src/qwenpaw/agents/skills/pdf-zh/scripts/convert_pdf_to_images.py, src/qwenpaw/agents/skills/pdf-zh/scripts/create_validation_image.py, src/qwenpaw/agents/skills/pdf-zh/scripts/extract_form_field_info.py, src/qwenpaw/agents/skills/pdf-zh/scripts/extract_form_structure.py, src/qwenpaw/agents/skills/pdf-zh/scripts/fill_fillable_fields.py, src/qwenpaw/agents/skills/pdf-zh/scripts/fill_pdf_form_with_annotations.py, src/qwenpaw/agents/skills/pptx-en/scripts/add_slide.py, src/qwenpaw/agents/skills/pptx-en/scripts/clean.py, src/qwenpaw/agents/skills/pptx-en/scripts/office/soffice.py, src/qwenpaw/agents/skills/pptx-en/scripts/office/validate.py, src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/base.py, src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/docx.py, src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/pptx.py, src/qwenpaw/agents/skills/pptx-en/scripts/office/validators/redlining.py, src/qwenpaw/agents/skills/pptx-en/scripts/thumbnail.py, src/qwenpaw/agents/skills/pptx-zh/scripts/add_slide.py, src/qwenpaw/agents/skills/pptx-zh/scripts/clean.py, src/qwenpaw/agents/skills/pptx-zh/scripts/office/soffice.py, src/qwenpaw/agents/skills/pptx-zh/scripts/office/validate.py, src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/base.py, src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/docx.py, src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/pptx.py, src/qwenpaw/agents/skills/pptx-zh/scripts/office/validators/redlining.py, src/qwenpaw/agents/skills/pptx-zh/scripts/thumbnail.py, src/qwenpaw/agents/skills/xlsx-en/scripts/office/soffice.py, src/qwenpaw/agents/skills/xlsx-en/scripts/office/validate.py, src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/base.py, src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/docx.py, src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/pptx.py, src/qwenpaw/agents/skills/xlsx-en/scripts/office/validators/redlining.py, src/qwenpaw/agents/skills/xlsx-en/scripts/recalc.py, src/qwenpaw/agents/skills/xlsx-zh/scripts/office/soffice.py, src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validate.py, src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/base.py, src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/docx.py, src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/pptx.py, src/qwenpaw/agents/skills/xlsx-zh/scripts/office/validators/redlining.py, src/qwenpaw/agents/skills/xlsx-zh/scripts/recalc.py, src/qwenpaw/agents/tools/deprecated_browser/browser_control.py, src/qwenpaw/app/_app.py, src/qwenpaw/app/chats/legacy_cleanup.py, src/qwenpaw/backup/_ops/sqlite_snapshot.py, src/qwenpaw/channel_protocol/shared_worker.py, src/qwenpaw/cli/app_cmd.py, src/qwenpaw/cli/channels_cmd.py, src/qwenpaw/cli/plugin_session.py, src/qwenpaw/hub/control_app.py, src/qwenpaw/hub/model_service/listener.py, src/qwenpaw/hub/process_isolation.py, src/qwenpaw/hub/windows_reverse_tunnel.py, src/qwenpaw/hub/windows_runtime_bridge.py, src/qwenpaw/modes/coding/_worker.py, src/qwenpaw/plugins/check.py, src/qwenpaw/plugins/dependency_recovery.py, src/qwenpaw/plugins/dependency_worker.py, src/qwenpaw/plugins/execution/worker.py, src/qwenpaw/plugins/testing.py, src/qwenpaw/providers/oauth/chatgpt.py, src/qwenpaw/tauri/cli_entry.py, src/qwenpaw/tauri/entry.py, src/qwenpaw/utils/port.py. Port every entry point, in that shape?

> Yes: an axum front door (`app front-door`) takes the server over first

**D2** (blocked plugins/apps/agent-kanban/backend/): plugins/apps/agent-kanban/backend/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D3** (blocked plugins/apps/qwenpaw-creator/backend/): plugins/apps/qwenpaw-creator/backend/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D4** (blocked plugins/apps/qwenpaw-creator/backend/api/): plugins/apps/qwenpaw-creator/backend/api/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D5** (blocked plugins/apps/qwenpaw-creator/backend/services/media_files/live_operation/): plugins/apps/qwenpaw-creator/backend/services/media_files/live_operation/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D6** (blocked plugins/apps/qwenpaw-creator/backend/utils/): plugins/apps/qwenpaw-creator/backend/utils/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D7** (blocked plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/renderers/): plugins/apps/qwenpaw-creator/backend/vendor/media_toolkit/renderers/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D8** (blocked plugins/apps/qwenpaw-data/backend/): plugins/apps/qwenpaw-data/backend/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D9** (blocked plugins/bundle/chrome/api/): plugins/bundle/chrome/api/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D10** (blocked plugins/bundle/cloudpaw/routers/): plugins/bundle/cloudpaw/routers/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D11** (blocked plugins/bundle/computer-use/computer_use/): plugins/bundle/computer-use/computer_use/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D12** (blocked plugins/bundle/qwenpaw-pet/): plugins/bundle/qwenpaw-pet/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D13** (blocked plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/): plugins/bundle/qwenpaw-pet/qwenpaw_pet_desktop/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D14** (blocked plugins/harness/codex/): plugins/harness/codex/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D15** (blocked plugins/memory/openviking/backend/): plugins/memory/openviking/backend/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D16** (blocked src/qwenpaw/agents/acp/): src/qwenpaw/agents/acp/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D17** (blocked src/qwenpaw/app/): src/qwenpaw/app/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D18** (blocked src/qwenpaw/app/channels/): src/qwenpaw/app/channels/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D19** (blocked src/qwenpaw/app/chats/): src/qwenpaw/app/chats/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D20** (blocked src/qwenpaw/app/crons/): src/qwenpaw/app/crons/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D21** (blocked src/qwenpaw/app/mcp/): src/qwenpaw/app/mcp/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D22** (blocked src/qwenpaw/app/routers/): src/qwenpaw/app/routers/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D23** (blocked src/qwenpaw/browser/control_link/cdp/): src/qwenpaw/browser/control_link/cdp/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D24** (blocked src/qwenpaw/browser/control_link/chrome/): src/qwenpaw/browser/control_link/chrome/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D25** (blocked src/qwenpaw/browser/execution/): src/qwenpaw/browser/execution/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D26** (blocked src/qwenpaw/channel_protocol/): src/qwenpaw/channel_protocol/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D27** (blocked src/qwenpaw/cli/): src/qwenpaw/cli/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D28** (blocked src/qwenpaw/config/): src/qwenpaw/config/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D29** (blocked src/qwenpaw/hub/): src/qwenpaw/hub/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D30** (blocked src/qwenpaw/hub/model_service/): src/qwenpaw/hub/model_service/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D31** (blocked src/qwenpaw/market/providers/): src/qwenpaw/market/providers/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D32** (blocked src/qwenpaw/memory/): src/qwenpaw/memory/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D33** (blocked src/qwenpaw/modes/coding/): src/qwenpaw/modes/coding/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D34** (blocked src/qwenpaw/observability/): src/qwenpaw/observability/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D35** (blocked src/qwenpaw/pawapp/): src/qwenpaw/pawapp/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D36** (blocked src/qwenpaw/plugins/): src/qwenpaw/plugins/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D37** (blocked src/qwenpaw/plugins/execution/): src/qwenpaw/plugins/execution/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D38** (blocked src/qwenpaw/services/): src/qwenpaw/services/ is blocked: Uses dynamic code (eval, code built at runtime or computed imports). Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D39** (blocked src/qwenpaw/tauri/): src/qwenpaw/tauri/ is blocked: `uvicorn` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D40** (blocked src/qwenpaw/user_assets/): src/qwenpaw/user_assets/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D41** (blocked src/qwenpaw/utils/): src/qwenpaw/utils/ is blocked: `fastapi` has no Rust equivalent. Rework that part in Rust, or keep the unit outside?

> Research the blocker first; then port it with the piece that uses it

**D42** (dependency fastapi): No crate does what fastapi does (used by 24 units; Web framework: keep the app in Python). Reimplement what the app uses, or drop the feature?

> Reimplement only the part the app uses, proved by its recorded cases

**D43** (dependency uvicorn): No crate does what uvicorn does (used by 5 units; a server is an application rewrite, not a port). Reimplement what the app uses, or drop the feature?

> Reimplement only the part the app uses, proved by its recorded cases

**D44** (dependency agentscope): Which crate replaces agentscope (used by 62 units)?

> Research it against primary sources into rust/research/agentscope.md before porting what uses it

**D45** (dependency defusedxml): Which crate replaces defusedxml (used by 16 units)?

> Research it against primary sources into rust/research/defusedxml.md before porting what uses it

**D46** (dependency psutil): Which crate replaces psutil (used by 13 units)?

> Research it against primary sources into rust/research/psutil.md before porting what uses it

**D47** (dependency packaging): Which crate replaces packaging (used by 12 units)?

> Research it against primary sources into rust/research/packaging.md before porting what uses it

**D48** (dependency jsonschema): Which crate replaces jsonschema (used by 5 units)?

> Research it against primary sources into rust/research/jsonschema.md before porting what uses it

**D49** (dependency dashscope): Which crate replaces dashscope (used by 4 units)?

> Research it against primary sources into rust/research/dashscope.md before porting what uses it

**D50** (dependency markdown-it): Which crate replaces markdown-it (used by 4 units)?

> Research it against primary sources into rust/research/markdown-it.md before porting what uses it

**D51** (dependency oss2): Which crate replaces oss2 (used by 4 units)?

> Research it against primary sources into rust/research/oss2.md before porting what uses it

**D52** (dependency pdf2image): Which crate replaces pdf2image (used by 4 units)?

> Research it against primary sources into rust/research/pdf2image.md before porting what uses it

**D53** (dependency reme): Which crate replaces reme (used by 4 units)?

> Research it against primary sources into rust/research/reme.md before porting what uses it

**D54** (dependency anthropic): Which crate replaces anthropic (used by 3 units)?

> Research it against primary sources into rust/research/anthropic.md before porting what uses it

**D55** (dependency apscheduler): Which crate replaces apscheduler (used by 3 units)?

> Research it against primary sources into rust/research/apscheduler.md before porting what uses it

**D56** (dependency filelock): Which crate replaces filelock (used by 3 units)?

> Research it against primary sources into rust/research/filelock.md before porting what uses it

**D57** (dependency frontmatter): Which crate replaces frontmatter (used by 3 units)?

> Research it against primary sources into rust/research/frontmatter.md before porting what uses it

**D58** (dependency json-repair): Which crate replaces json-repair (used by 3 units)?

> Research it against primary sources into rust/research/json-repair.md before porting what uses it

**D59** (dependency openai): Which crate replaces openai (used by 3 units)?

> Research it against primary sources into rust/research/openai.md before porting what uses it

**D60** (dependency alibabacloud-tea-openapi): Which crate replaces alibabacloud-tea-openapi (used by 2 units)?

> Research it against primary sources into rust/research/alibabacloud-tea-openapi.md before porting what uses it

**D61** (dependency alibabacloud-tea-util): Which crate replaces alibabacloud-tea-util (used by 2 units)?

> Research it against primary sources into rust/research/alibabacloud-tea-util.md before porting what uses it

**D62** (dependency certifi): Which crate replaces certifi (used by 2 units)?

> Research it against primary sources into rust/research/certifi.md before porting what uses it

**D63** (dependency dotenv): Which crate replaces dotenv (used by 2 units)?

> Research it against primary sources into rust/research/dotenv.md before porting what uses it

**D64** (dependency google): Which crate replaces google (used by 2 units)?

> Research it against primary sources into rust/research/google.md before porting what uses it

**D65** (dependency langfuse): Which crate replaces langfuse (used by 2 units)?

> Research it against primary sources into rust/research/langfuse.md before porting what uses it

**D66** (dependency openpyxl): Which crate replaces openpyxl (used by 2 units)?

> Research it against primary sources into rust/research/openpyxl.md before porting what uses it

**D67** (dependency pdfplumber): Which crate replaces pdfplumber (used by 2 units)?

> Research it against primary sources into rust/research/pdfplumber.md before porting what uses it

**D68** (dependency pypdf): Which crate replaces pypdf (used by 2 units)?

> Research it against primary sources into rust/research/pypdf.md before porting what uses it

**D69** (dependency referencing): Which crate replaces referencing (used by 2 units)?

> Research it against primary sources into rust/research/referencing.md before porting what uses it

**D70** (dependency textual): Which crate replaces textual (used by 2 units)?

> Research it against primary sources into rust/research/textual.md before porting what uses it

**D71** (dependency yarl): Which crate replaces yarl (used by 2 units)?

> Research it against primary sources into rust/research/yarl.md before porting what uses it

**D72** (dependency aibot): Which crate replaces aibot (used by 1 unit)?

> Research it against primary sources into rust/research/aibot.md before porting what uses it

**D73** (dependency alibabacloud-credentials): Which crate replaces alibabacloud-credentials (used by 1 unit)?

> Research it against primary sources into rust/research/alibabacloud-credentials.md before porting what uses it

**D74** (dependency alibabacloud-dingtalk): Which crate replaces alibabacloud-dingtalk (used by 1 unit)?

> Research it against primary sources into rust/research/alibabacloud-dingtalk.md before porting what uses it

**D75** (dependency audioop-lts): Which crate replaces audioop-lts (used by 1 unit)?

> Research it against primary sources into rust/research/audioop-lts.md before porting what uses it

**D76** (dependency context-manager): Which crate replaces context-manager (used by 1 unit)?

> Research it against primary sources into rust/research/context-manager.md before porting what uses it

**D77** (dependency crypto): Which crate replaces crypto (used by 1 unit)?

> Research it against primary sources into rust/research/crypto.md before porting what uses it

**D78** (dependency cv2): Which crate replaces cv2 (used by 1 unit)?

> Research it against primary sources into rust/research/cv2.md before porting what uses it

**D79** (dependency darabonba): Which crate replaces darabonba (used by 1 unit)?

> Research it against primary sources into rust/research/darabonba.md before porting what uses it

**D80** (dependency dashscope-realtime): Which crate replaces dashscope-realtime (used by 1 unit)?

> Research it against primary sources into rust/research/dashscope-realtime.md before porting what uses it

**D81** (dependency dingtalk-stream): Which crate replaces dingtalk-stream (used by 1 unit)?

> Research it against primary sources into rust/research/dingtalk-stream.md before porting what uses it

**D82** (dependency download-types): Which crate replaces download-types (used by 1 unit)?

> Research it against primary sources into rust/research/download-types.md before porting what uses it

**D83** (dependency easyocr): Which crate replaces easyocr (used by 1 unit)?

> Research it against primary sources into rust/research/easyocr.md before porting what uses it

**D84** (dependency fiona): Which crate replaces fiona (used by 1 unit)?

> Research it against primary sources into rust/research/fiona.md before porting what uses it

**D85** (dependency geopandas): Which crate replaces geopandas (used by 1 unit)?

> Research it against primary sources into rust/research/geopandas.md before porting what uses it

**D86** (dependency httpx-sse): Which crate replaces httpx-sse (used by 1 unit)?

> Research it against primary sources into rust/research/httpx-sse.md before porting what uses it

**D87** (dependency huggingface-hub): Which crate replaces huggingface-hub (used by 1 unit)?

> Research it against primary sources into rust/research/huggingface-hub.md before porting what uses it

**D88** (dependency imap-tools): Which crate replaces imap-tools (used by 1 unit)?

> Research it against primary sources into rust/research/imap-tools.md before porting what uses it

**D89** (dependency jsonschema-specifications): Which crate replaces jsonschema-specifications (used by 1 unit)?

> Research it against primary sources into rust/research/jsonschema-specifications.md before porting what uses it

**D90** (dependency keyring): Which crate replaces keyring (used by 1 unit)?

> Research it against primary sources into rust/research/keyring.md before porting what uses it

**D91** (dependency lark-oapi): Which crate replaces lark-oapi (used by 1 unit)?

> Research it against primary sources into rust/research/lark-oapi.md before porting what uses it

**D92** (dependency librosa): Which crate replaces librosa (used by 1 unit)?

> Research it against primary sources into rust/research/librosa.md before porting what uses it

**D93** (dependency linkify-it): Which crate replaces linkify-it (used by 1 unit)?

> Research it against primary sources into rust/research/linkify-it.md before porting what uses it

**D94** (dependency livekit): Which crate replaces livekit (used by 1 unit)?

> Research it against primary sources into rust/research/livekit.md before porting what uses it

**D95** (dependency model-types): Which crate replaces model-types (used by 1 unit)?

> Research it against primary sources into rust/research/model-types.md before porting what uses it

**D96** (dependency modelscope-hub): Which crate replaces modelscope-hub (used by 1 unit)?

> Research it against primary sources into rust/research/modelscope-hub.md before porting what uses it

**D97** (dependency mpl-toolkits): Which crate replaces mpl-toolkits (used by 1 unit)?

> Research it against primary sources into rust/research/mpl-toolkits.md before porting what uses it

**D98** (dependency msal): Which crate replaces msal (used by 1 unit)?

> Research it against primary sources into rust/research/msal.md before porting what uses it

**D99** (dependency mss): Which crate replaces mss (used by 1 unit)?

> Research it against primary sources into rust/research/mss.md before porting what uses it

**D100** (dependency multidict): Which crate replaces multidict (used by 1 unit)?

> Research it against primary sources into rust/research/multidict.md before porting what uses it

**D101** (dependency nbformat): Which crate replaces nbformat (used by 1 unit)?

> Research it against primary sources into rust/research/nbformat.md before porting what uses it

**D102** (dependency nio): Which crate replaces nio (used by 1 unit)?

> Research it against primary sources into rust/research/nio.md before porting what uses it

**D103** (dependency opencc): Which crate replaces opencc (used by 1 unit)?

> Research it against primary sources into rust/research/opencc.md before porting what uses it

**D104** (dependency paho): Which crate replaces paho (used by 1 unit)?

> Research it against primary sources into rust/research/paho.md before porting what uses it

**D105** (dependency pkg-resources): Which crate replaces pkg-resources (used by 1 unit)?

> Research it against primary sources into rust/research/pkg-resources.md before porting what uses it

**D106** (dependency pyinstaller): Which crate replaces pyinstaller (used by 1 unit)?

> Research it against primary sources into rust/research/pyinstaller.md before porting what uses it

**D107** (dependency pypdfium2): Which crate replaces pypdfium2 (used by 1 unit)?

> Research it against primary sources into rust/research/pypdfium2.md before porting what uses it

**D108** (dependency pyside6): Which crate replaces pyside6 (used by 1 unit)?

> Research it against primary sources into rust/research/pyside6.md before porting what uses it

**D109** (dependency pyvoip): Which crate replaces pyvoip (used by 1 unit)?

> Research it against primary sources into rust/research/pyvoip.md before porting what uses it

**D110** (dependency qoder-agent-sdk): Which crate replaces qoder-agent-sdk (used by 1 unit)?

> Research it against primary sources into rust/research/qoder-agent-sdk.md before porting what uses it

**D111** (dependency questionary): Which crate replaces questionary (used by 1 unit)?

> Research it against primary sources into rust/research/questionary.md before porting what uses it

**D112** (dependency resvg-py): Which crate replaces resvg-py (used by 1 unit)?

> Research it against primary sources into rust/research/resvg-py.md before porting what uses it

**D113** (dependency runtime-release): Which crate replaces runtime-release (used by 1 unit)?

> Research it against primary sources into rust/research/runtime-release.md before porting what uses it

**D114** (dependency segno): Which crate replaces segno (used by 1 unit)?

> Research it against primary sources into rust/research/segno.md before porting what uses it

**D115** (dependency shortuuid): Which crate replaces shortuuid (used by 1 unit)?

> Research it against primary sources into rust/research/shortuuid.md before porting what uses it

**D116** (dependency slack-bolt): Which crate replaces slack-bolt (used by 1 unit)?

> Research it against primary sources into rust/research/slack-bolt.md before porting what uses it

**D117** (dependency slack-sdk): Which crate replaces slack-sdk (used by 1 unit)?

> Research it against primary sources into rust/research/slack-sdk.md before porting what uses it

**D118** (dependency tea): Which crate replaces tea (used by 1 unit)?

> Research it against primary sources into rust/research/tea.md before porting what uses it

**D119** (dependency tree-sitter): Which crate replaces tree-sitter (used by 1 unit)?

> Research it against primary sources into rust/research/tree-sitter.md before porting what uses it

**D120** (dependency tree-sitter-bash): Which crate replaces tree-sitter-bash (used by 1 unit)?

> Research it against primary sources into rust/research/tree-sitter-bash.md before porting what uses it

**D121** (dependency trimesh): Which crate replaces trimesh (used by 1 unit)?

> Research it against primary sources into rust/research/trimesh.md before porting what uses it

**D122** (dependency twilio): Which crate replaces twilio (used by 1 unit)?

> Research it against primary sources into rust/research/twilio.md before porting what uses it

**D123** (dependency typesafe-sdk): Which crate replaces typesafe-sdk (used by 1 unit)?

> Research it against primary sources into rust/research/typesafe-sdk.md before porting what uses it

**D124** (dependency watchfiles): Which crate replaces watchfiles (used by 1 unit)?

> Research it against primary sources into rust/research/watchfiles.md before porting what uses it

**D125** (dependency wcmatch): Which crate replaces wcmatch (used by 1 unit)?

> Research it against primary sources into rust/research/wcmatch.md before porting what uses it

**D126** (dependency webview): Which crate replaces webview (used by 1 unit)?

> Research it against primary sources into rust/research/webview.md before porting what uses it

**D127** (dependency whisper): Which crate replaces whisper (used by 1 unit)?

> Research it against primary sources into rust/research/whisper.md before porting what uses it

**D128** (dependency agent-client-protocol): Which crate replaces agent-client-protocol (declared, no unit imports it)?

> Research it against primary sources into rust/research/agent-client-protocol.md before porting what uses it

**D129** (dependency google-genai): Which crate replaces google-genai (declared, no unit imports it)?

> Research it against primary sources into rust/research/google-genai.md before porting what uses it

**D130** (dependency markdown-it-py): Which crate replaces markdown-it-py (declared, no unit imports it)?

> Research it against primary sources into rust/research/markdown-it-py.md before porting what uses it

**D131** (dependency mcp): Which crate replaces mcp (declared, no unit imports it)?

> Research it against primary sources into rust/research/mcp.md before porting what uses it

**D132** (dependency onnxruntime): Which crate replaces onnxruntime (declared, no unit imports it)?

> Research it against primary sources into rust/research/onnxruntime.md before porting what uses it

**D133** (dependency playwright): Which crate replaces playwright (declared, no unit imports it)?

> Research it against primary sources into rust/research/playwright.md before porting what uses it

**D134** (dependency python-dotenv): Which crate replaces python-dotenv (declared, no unit imports it)?

> Research it against primary sources into rust/research/python-dotenv.md before porting what uses it

**D135** (dependency python-socks): Which crate replaces python-socks (declared, no unit imports it)?

> Research it against primary sources into rust/research/python-socks.md before porting what uses it

**D136** (dependency pywebview): Which crate replaces pywebview (declared, no unit imports it)?

> Research it against primary sources into rust/research/pywebview.md before porting what uses it

**D137** (dependency pywinpty): Which crate replaces pywinpty (declared, no unit imports it)?

> Research it against primary sources into rust/research/pywinpty.md before porting what uses it

**D138** (dependency reme-ai): Which crate replaces reme-ai (declared, no unit imports it)?

> Research it against primary sources into rust/research/reme-ai.md before porting what uses it

**D139** (dependency reme-auto-fin): Which crate replaces reme-auto-fin (declared, no unit imports it)?

> Research it against primary sources into rust/research/reme-auto-fin.md before porting what uses it

**D140** (dependency reme-daily-paper): Which crate replaces reme-daily-paper (declared, no unit imports it)?

> Research it against primary sources into rust/research/reme-daily-paper.md before porting what uses it

**D141** (dependency tzdata): Which crate replaces tzdata (declared, no unit imports it)?

> Research it against primary sources into rust/research/tzdata.md before porting what uses it

**D142** (dependency pydantic): pydantic maps to serde, garde only in part (used by 46 units; Validation errors will differ). Use it?

> Use serde, garde, and record cases for the behavior it does not cover

**D143** (dependency pillow): pillow maps to image only in part (used by 21 units). Use it?

> Use image, and record cases for the behavior it does not cover

**D144** (dependency pyyaml): pyyaml maps to serde_yaml_ng, saphyr only in part (used by 14 units; Round-tripping comments is not covered). Use it?

> Use serde_yaml_ng, saphyr, and record cases for the behavior it does not cover

**D145** (dependency lxml): lxml maps to quick-xml, scraper only in part (used by 6 units). Use it?

> Use quick-xml, scraper, and record cases for the behavior it does not cover

**D146** (dependency numpy): numpy maps to ndarray only in part (used by 5 units; Broadcasting and dtype rules differ; check numerics). Use it?

> Use ndarray, and record cases for the behavior it does not cover

**D147** (dependency cryptography): cryptography maps to ring, RustCrypto crates only in part (used by 4 units). Use it?

> Use ring, RustCrypto crates, and record cases for the behavior it does not cover

**D148** (dependency anyio): anyio maps to tokio only in part (used by 2 units). Use it?

> Use tokio, and record cases for the behavior it does not cover

**D149** (dependency imageio-ffmpeg): imageio-ffmpeg maps to ffmpeg-next only in part (used by 1 unit; Binds the C libraries. For pure Rust, remade-ffmpeg covers a subset of codecs (and has an ffmpeg-compatible CLI): check its codec table). Use it?

> Use ffmpeg-next, and record cases for the behavior it does not cover

**D150** (dependency matplotlib): matplotlib maps to plotters only in part (used by 1 unit). Use it?

> Use plotters, and record cases for the behavior it does not cover

**D151** (dependency pandas): pandas maps to polars only in part (used by 1 unit; Different API; port by behavior, not by call). Use it?

> Use polars, and record cases for the behavior it does not cover

**D152** (dependency psycopg): psycopg maps to sqlx only in part (used by 1 unit; ORM layers port by hand). Use it?

> Use sqlx, and record cases for the behavior it does not cover

**D153** (tangled units): plugins/apps/qwenpaw-creator/backend/services/web_grounding/, plugins/apps/qwenpaw-creator/backend/services/web_grounding/providers/ import each other (4986 lines). Port them as one piece?

> Yes: one piece in wave 0, no glue between its parts

**D154** (tangled units): src/qwenpaw/, src/qwenpaw/_compat/, src/qwenpaw/agent_stats/, src/qwenpaw/agents/, src/qwenpaw/agents/acp/, src/qwenpaw/agents/context/, src/qwenpaw/agents/context/scroll/, src/qwenpaw/agents/context/visual_compression/pipeline/, src/qwenpaw/agents/context/visual_compression/runtime/, src/qwenpaw/agents/memory/, src/qwenpaw/agents/memory/proactive/, src/qwenpaw/agents/skill_system/, src/qwenpaw/agents/tools/, src/qwenpaw/agents/tools/deprecated_browser/, src/qwenpaw/agents/tools/websearch/, src/qwenpaw/agents/utils/, src/qwenpaw/app/, src/qwenpaw/app/app_services/, src/qwenpaw/app/approvals/, src/qwenpaw/app/channels/, src/qwenpaw/app/chats/, src/qwenpaw/app/chats/repo/, src/qwenpaw/app/crons/, src/qwenpaw/app/crons/repo/, src/qwenpaw/app/mail/, src/qwenpaw/app/mcp/, src/qwenpaw/app/routers/, src/qwenpaw/app/workspace/, src/qwenpaw/backup/, src/qwenpaw/backup/_ops/, src/qwenpaw/backup/_utils/, src/qwenpaw/backup/_utils/signing/, src/qwenpaw/browser/, src/qwenpaw/browser/control_link/, src/qwenpaw/browser/control_link/cdp/, src/qwenpaw/browser/control_link/chrome/, src/qwenpaw/browser/control_link/playwright/, src/qwenpaw/browser/execution/, src/qwenpaw/browser/runtime/, src/qwenpaw/browser/runtime/observation/, src/qwenpaw/browser/sdk/, src/qwenpaw/browser/telemetry/, src/qwenpaw/channel_protocol/, src/qwenpaw/checkpoints/, src/qwenpaw/cli/, src/qwenpaw/cli/tui/, src/qwenpaw/cli/tui/transport/, src/qwenpaw/cli/tui/widgets/, src/qwenpaw/config/, src/qwenpaw/drivers/, src/qwenpaw/drivers/adapters/, src/qwenpaw/drivers/credentials/, src/qwenpaw/envs/, src/qwenpaw/governance/, src/qwenpaw/hooks/, src/qwenpaw/hooks/bootstrap/, src/qwenpaw/hooks/cron/, src/qwenpaw/hooks/error/, src/qwenpaw/hooks/observability/, src/qwenpaw/hooks/request_setup/, src/qwenpaw/hooks/session/, src/qwenpaw/hooks/skill_env/, src/qwenpaw/hub/, src/qwenpaw/hub/model_service/, src/qwenpaw/loop/, src/qwenpaw/loop/gates/, src/qwenpaw/market/, src/qwenpaw/market/providers/, src/qwenpaw/memory/, src/qwenpaw/modes/, src/qwenpaw/modes/advisor/, src/qwenpaw/modes/coding/, src/qwenpaw/modes/custom_loop/, src/qwenpaw/modes/default/, src/qwenpaw/modes/goal/, src/qwenpaw/modes/mission/, src/qwenpaw/observability/, src/qwenpaw/pawapp/, src/qwenpaw/plugins/, src/qwenpaw/plugins/execution/, src/qwenpaw/portability/, src/qwenpaw/portability/providers/, src/qwenpaw/providers/, src/qwenpaw/providers/oauth/, src/qwenpaw/providers/services/, src/qwenpaw/remote_access/, src/qwenpaw/runtime/, src/qwenpaw/runtime/backends/, src/qwenpaw/runtime/commands/, src/qwenpaw/runtime/commands/control/, src/qwenpaw/sandbox/, src/qwenpaw/security/, src/qwenpaw/security/skill_scanner/, src/qwenpaw/security/skill_scanner/analyzers/, src/qwenpaw/security/tool_guard/, src/qwenpaw/security/tool_guard/guardians/, src/qwenpaw/services/, src/qwenpaw/tauri/, src/qwenpaw/token_usage/, src/qwenpaw/tool_calls/, src/qwenpaw/utils/ import each other (336745 lines). Port them as one piece?

> Yes: one piece in wave 2, no glue between its parts

**D155** (tangled units): plugins/bundle/chrome/, plugins/bundle/chrome/api/ import each other (1023 lines). Port them as one piece?

> Yes: one piece in wave 3, no glue between its parts

**D156** (tangled units): plugins/bundle/computer-use/computer_use/, plugins/bundle/computer-use/computer_use/transport/ import each other (2599 lines). Port them as one piece?

> Yes: one piece in wave 3, no glue between its parts


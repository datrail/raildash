# Configuration

Every RailDash setting, and where it is described. Defaults are given in
the linked section.

| Environment variable | `raildash` flag | What it sets | Described in |
| --- | --- | --- | --- |
| `RAILDASH_DB` | `--db` | The SQLite database (`raildash.db`; `/data/raildash.db` in the image) | [README](../README.md#use) |
| | `serve --host`, `--port` | Where the server listens (`127.0.0.1:8000`; the image binds `0.0.0.0`) | [local-write-safety.md](local-write-safety.md#the-local-write-token) |
| `RAILDASH_TOKEN` | | The local write token, instead of `<db path>.token` | [local-write-safety.md](local-write-safety.md#the-local-write-token) |
| `RAILDASH_ALLOWED_HOSTS` | | Extra names the `Host` check accepts | [local-write-safety.md](local-write-safety.md#the-local-write-token) |
| `RAILDASH_MAX_EVIDENCE_BUNDLE_BYTES` | | The largest evidence bundle taken | [asp-custody.md](asp-custody.md#http-evidence-bundle-ingest) |
| `RAILDASH_ASP_RETENTION_COUNT`, `RAILDASH_ASP_RETENTION_DAYS` | `asp retention-set` | How many ASPs, and how old, are kept | [asp-custody.md](asp-custody.md#identity-export-and-retention) |
| `RAILDASH_LEARNING_HOURS` | | A new agent's learning period | [data-guardrail.md](data-guardrail.md#learning-and-adopting) |
| `RAILDASH_BODY_KINDS` | | `off` reads every request body as an upload | [data-guardrail.md](data-guardrail.md#uploads-and-body-kinds) |
| `RAILDASH_GUARDRAIL_MAX_OPEN_ROWS`, `RAILDASH_GUARDRAIL_ACK_RETENTION_DAYS` | | Open guardrail rows per agent, and how long acknowledged rows are kept | [data-guardrail.md](data-guardrail.md#row-limits) |
| `RAILDASH_RC_URL`, `RAILDASH_RC_TOKEN_FILE`, `RAILDASH_RC_HOST_ID`, `RAILDASH_RC_SANDBOX_NAME`, `RAILDASH_RC_PLAN_INTERVAL` | `--rc-url`, `--rc-token-file`, `--rc-host-id`, `--rc-sandbox-name`, `--rc-plan-interval` | Fetching the capture plan from Rail Center | [data-guardrail.md](data-guardrail.md#the-capture-plan-from-rail-center) |
| `RAILDASH_CLASSIFIER_MODEL_URL`, `RAILDASH_CLASSIFIER_MODEL`, `RAILDASH_CLASSIFIER_API_KEY_FILE` | | The data-action classifier's optional model step | [data-guardrail.md](data-guardrail.md#the-data-action-classifiers-model-step) |
| `RAILDASH_NOTIFY_URL`, `RAILDASH_PUBLIC_URL` | `--notify-url`, `--public-url` | Alerts to a webhook | [alerts.md](alerts.md) |

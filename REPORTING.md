# Report intake

The production Worker in worker.mjs handles HTTPS POST /api/v1/reports at antivirus.innova.bi. The root displays the privacy notice. No public report viewer, report retrieval, raw log endpoint or document upload is exposed.

## Explicit approval

The desktop app validates the selected summary, previews the exact immutable JSON locally and requires an affirmative click for each request. Closing or cancelling keeps the report local. No preflight, connectivity test, background retry or consent storage. The transport is private and only called from the approval flow. A network error may happen after acceptance. Review before retrying.

The server requires X-MayundoGuard-Consent with value reviewed-once-v1, rejects redirects from the client by client policy, and validates the JSON schema. The header marks the approved client flow. Third-party clients can forge it. It cannot independently prove a human clicked a button. Treat submissions as unverified. Never follow submitted URLs.

## Storage and access

The Cloudflare Worker uses a private REPORTS binding to the MayundoGuard-Reports-30d KV namespace. Authorized account administrators can inspect entries in Cloudflare Workers KV. Keys have random IDs. Each write expires 2592000 seconds after receipt regardless of the submitted timestamp. Local reports and backups have separate lifetimes. The Worker saves no IP address or request headers in KV. Cloudflare processes network metadata, including IP for the LIMIT binding (10 requests per 60 seconds per IP per location). Worker observability is off. Hostnames can still be sensitive.

The optional legacy Node example is for local testing only. It does not manage retention. Production uses the Worker only.

## Checks

Run the Windows build tests to verify cancellation, per-request confirmation, invalid inputs and the exact confirmed body using a mock transport. The production smoke test used synthetic data with a reserved example domain and no personal information. Missing approval returned 403, an unexpected field returned 400 and a valid request returned 201. A KV expiration check confirmed the configured lifetime. The synthetic entry was deleted.

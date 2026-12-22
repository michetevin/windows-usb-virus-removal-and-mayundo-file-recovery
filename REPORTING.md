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

## Owner dashboard

[Sign in](https://antivirus.innova.bi/dashboard) with the email registered for Cloudflare Access and the one-time code. Sessions last eight hours. Sign out when finished. The same URL serves authenticated report pages to the dashboard. Public POST requests to the separate intake path still require individual app approval. The dashboard cannot submit reports.

Use Reports for individual submissions, Variants for distinct SHA-256 groups, and Domains for defanged hostnames. Expand any row for evidence. Search by hash, host or family. The client clock is untrusted. Receipt time is derived from KV expiration minus the fixed 30-day lifetime. No automatic sharing or upload of historical logs.

Version 1 reports contain static hosts. Version 2 adds one signal per host in the same order. Static means no matched event was supplied, including when history was unavailable. DNS indicates a matching DNS Client or Sysmon lookup. Connection indicates a matching Sysmon event 3. Both may be reported together. These are machine-wide observations and cannot attribute a connection to the suspected file. Distinct hashes do not necessarily imply distinct virus families. The reviewer should corroborate untrusted claims.

Deployment requires Cloudflare Access covering /dashboard and its subpaths, one allowlisted owner, and Worker bindings ISSUER (Access team HTTPS origin), AUD (application audience), OWNER (email secret), REPORTS and LIMIT. Without identity bindings the dashboard denies access. Verify the signed Access JWT, owner, expiry, audience and issuer on every page and data request. Never put identity settings in the repository. Run node dashboard-test.mjs for synthetic authentication, intake and rendering checks.

## GLP Removal

The public report service is [GLP Removal](https://glp-removal.innova.bi). Both glp-removal.innova.bi and antivirus.innova.bi accept the same individually approved POST format and use the same private storage and expiration. Existing MayundoGuard applications keep their original upload URL. The new alias redirects owner login to the existing Cloudflare Access protected dashboard. No public report feed is available.



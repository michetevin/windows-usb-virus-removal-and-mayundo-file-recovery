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

[Sign in](https://review.innova.bi/) with an authorized address. Request one code, then enter it in the same browser within ten minutes. Wait at least one minute before requesting another. Sessions expire in eight hours. Sign out on shared computers. The owner can open Reviewers, authorize individual addresses or remove them. New reviewers can see all retained reports. No invitation is sent automatically. Removing someone also removes their session and outstanding challenge.

Use Reports for individual submissions, Variants for distinct SHA-256 groups, and Domains for defanged hostnames. Expand any row for evidence. Search by hash, host or family. The client clock is untrusted. Receipt time is derived from KV expiration minus the fixed 30-day lifetime. No automatic sharing or upload of historical logs.

Version 1 reports contain static hosts. Version 2 adds one signal per host in the same order. Static means no matched event was supplied, including when history was unavailable. DNS indicates a matching DNS Client or Sysmon lookup. Connection indicates a matching Sysmon event 3. Both may be reported together. These are machine-wide observations and cannot attribute a connection to the suspected file. Distinct hashes do not necessarily imply distinct virus families. The reviewer should corroborate untrusted claims.

Authentication runs in the Worker on review.innova.bi. The email service delivers codes directly without Cloudflare Access. Configure the OWNER email secret, seed that address in reviewers, initialize D1 AUTH using auth.sql and bind EMAIL, LOGIN_LIMIT, REPORTS and LIMIT. Apply the scheduled cleanup hourly. Never commit owner addresses or credentials. Authorization is checked on each request. Codes expire in ten minutes, allow five attempts and are bound to a browser cookie. D1 stores digests for codes and sessions. Access revocation cannot retract information already viewed. Use node dashboard-test.mjs for synthetic verification.

## GLP Removal

The public report service is [GLP Removal](https://glp-removal.innova.bi). Both glp-removal.innova.bi and antivirus.innova.bi accept the same individually approved POST format and use the same private storage and expiration. Existing MayundoGuard applications keep their original upload URL. Both login links redirect to review.innova.bi. No public report feed is available.




Login troubleshooting: a challenge records a short-lived provider acceptance status or sanitized error category, never the plaintext code. On existing D1 deployments missing this column, apply ALTER TABLE challenge ADD COLUMN delivery TEXT before upgrading. Acceptance is not a delivery receipt. Use Email Sending activity events to confirm delivery to the receiving mail server. The same-origin referrer policy preserves the Origin header for form submissions without sending referrers to other sites.

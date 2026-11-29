# tor-exit-lookup MCP — operating manual

This server reports whether an IP address is a **Tor Exit node**, answered
offline from a locally cached copy of the Tor Project's `torbulkexitlist`
(membership) enriched with `exit-addresses` (per-node metadata). All checks are
offline; only `update_list` touches the network. **No credentials are required.**

Call `list_status` first to confirm a list exists and is fresh. If it does not
exist, call `update_list` (no token needed).

## Tools

### `get_usage`
Returns this manual. No arguments.

### `list_status`
Reports `generated`, `exit_nodes` (with `v4`/`v6`), `meta_count`, `stale`,
`age_hours`, `sources`, and the store `path`. No arguments. Returns an error
result when no list exists yet.

### `update_list`
Downloads the latest `torbulkexitlist` and `exit-addresses` and rebuilds the
local store. No arguments, no credentials. Returns counts on success. A metadata
(`exit-addresses`) fetch failure is soft: membership is still updated and a
`meta_warning` is included; a `torbulkexitlist` failure is a hard error.

### `check_ip`
IP → is it a Tor Exit node?
- Arguments: `ip` (string) **or** `ips` (array of strings). At least one required.
- Result: a JSON array, one object per input, each with `input` and `is_exit`.
  On a hit with metadata, `fingerprint`, `published`, and `last_status` are also
  present. Invalid addresses come back with `is_exit:false` and
  `error:"invalid address"`.
- Membership is authoritative from `torbulkexitlist`; missing metadata never
  changes `is_exit`.

## The list lifecycle

`update_list` downloads the whole exit list once and stores it locally; every
`check_ip` is then an offline membership test. Freshness lives inside the store
(`generated`), not the file mtime. The upstream list refreshes about every 30
minutes; the CLI auto-refetches past a TTL (30-minute floor) out of fetch
etiquette. `list_status` reports `stale:true` once the copy is over 24 hours old.

## Arguments are strict

Every tool refuses an argument it does not declare, naming it, and an argument
of the wrong type. Errors are JSON — `{"code": …, "message": …, "details": …}`
— with the argument in `details.argument`: `{"code":"invalid_arguments",
"message":"unknown argument \"ipx\"","details":{"argument":"ipx"}}`.
Nothing runs before the arguments decode, so a rejected call reads no list and
downloads nothing — fix the name or the type and call again. This is the
enforcing half of the closed schemas (org ADR-021 §4); a batch sent under a
misspelt `ips` used to check nothing at all.

## Recovery table

| Symptom (error `code`, or result) | What it means | What to do |
|---|---|---|
| `invalid_arguments` | An argument this tool does not declare (usually a typo), or one of the wrong JSON type (`ip` is a string, `ips` an array of strings); `details.argument` names it | Fix that argument and call again |
| `internal_error` | A failure of the server's own (a result that could not be encoded), not caused by the arguments | Report it; calling again will not help |
| `missing_argument`, `details.one_of` | Neither `ip` nor `ips` was given | Give one of the arguments named |
| `no_list` | The list has not been downloaded | Call `update_list` |
| `list_error` | The store exists but cannot be read | Call `update_list` to rebuild it |
| `update_failed` | `update_list` could not download or rebuild the list; the message says why | Retry later; the previous list is left as it was |
| `check_ip` → `error:"invalid address"` | The input was not a valid IP | Fix the input |
| `is_exit:false` (no error) | Address is not a known Tor exit | Expected; no action |
| `is_exit:true`, no `fingerprint` | Membership hit without metadata | Expected; membership is still authoritative |
| `update_list` → `meta_warning` set | exit-addresses could not be fetched | Membership is updated; metadata will fill in on a later `update_list` |
| `list_status` → `stale:true` | List older than 24h | Call `update_list` to refresh |

## Attribution

Data: the Tor Project exit list (https://check.torproject.org/torbulkexitlist and
https://check.torproject.org/exit-addresses). The cached copy is local and is not
redistributed.

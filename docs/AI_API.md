# AI investigation API

`aceapi_ai/` is the read-only API that AI agents and other investigation tooling use. It runs in
its own container (`http-api-ai`, `api_ai_uvicorn.py`), which holds no encryption capability
(`aceapi_ai/startup_checks.py`), and nginx serves it under `/ai/v1`. The OpenAPI document is at
`/ai/v1/openapi.json`.

A client authenticates with an API key in the `x-ace-auth` header. Every route that reads data
needs its own `ai:` permission, which both the key's owner and the key's scope must hold. Those
reads write an `AI_AUDIT` line to the `ace.ai_audit` logger (`aceapi_ai/audit.py`). The query,
search, export and file content routes are also rate limited, each in its own bucket
(`aceapi_ai/limited.py`): a 429 carries `Retry-After`, a 503 means the limiter is unavailable, and
a 504 means the work timed out.

| Route | Permission | What it returns |
|---|---|---|
| `GET /backends` | any valid key | the enabled query backends, and whether the key reaches each one |
| `POST /query/{backend}` | `ai:<backend>` | a read-only query against a configured backend |
| `GET /alerts/{uuid}` | `ai:alert` | the alert's analysis tree and database state, with its version token as the ETag |
| `GET /alerts/{uuid}/logs` | `ai:alert` | the alert's `saq.log` |
| `GET /alerts/{uuid}/download` | `ai:alert` | the alert's storage directory, as a zip encrypted with the password `infected` |
| `GET /alerts/{uuid}/observables/{observable_uuid}/content` | `ai:file` | one range of a file observable's content (below) |
| `GET /events/{id or uuid}` | `ai:event` | an ACE Event and the version tokens of its alerts |
| `POST /search/alerts`, `POST /search/similar` | `ai:search` | alert search (`docs/SEARCH.md`) |
| `GET /export/alerts`, `POST /export/observables` | `ai:export` | the bulk export of alerts and observable values |

## File content

`GET /alerts/{uuid}` carries a file observable's metadata (its sha256 value, `file_path`, size,
hashes and mime type) but never its content. A client that needs the content asks for it by the
observable's uuid, one range at a time:

```
GET /ai/v1/alerts/{alert_uuid}/observables/{observable_uuid}/content?mode=text&offset=0&length=65536
```

`mode` is `text` (the default: UTF-8, undecodable bytes replaced with U+FFFD) or `hex` (as
`hexdump -C -s offset` prints it). `length` defaults to 64 KiB and may be at most 1 MiB. The
response is `size` (the whole file's), `offset`, `length` (the bytes `content` covers), `next_offset`
(null at the end of the file) and `content`. In text mode a range that ends inside a character
stops before it, so `length` can be up to 3 bytes less than asked for. An offset past the end of
the file is a 416.

The permission is `ai:file` rather than `ai:alert` because file content is analyzed, possibly
hostile material, and giving it to a model is a separate decision from letting the model read the
alert. Grant it with `ace perm user add <user> ai:file` and add it to the key's scope
(`ace user add-api-key <user> --scope ai:alert,ai:file,...`).

The file is found by the observable's uuid in the alert's `data.json`, as the alert page finds it.
Its path, links followed, has to be a regular file inside the alert's `files/` directory; anything
else is a 404 and a WARNING in the log. Each read is audited as `file_content` with the range and
the size of the file, never the content, and rate limited by `ai_api.file_content_limits`.

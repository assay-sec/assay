# Out-of-band callback probe (`--tools canary`)

`assay scan --tools canary` finds server-side request forgery (SSRF) that gives no visible answer:
it starts one small receiver container of Assay's own on the run's isolated network, sends one
request per URL-like parameter with the receiver's address in that parameter, and reports a finding
when the target itself called the receiver back.

## What it does

- The receiver is fixed: the container `assay-<run id>-canary`, reachable from the target and from
  Assay's own containers only as `assay-canary:8080`. It runs from the pinned runner image
  (`python:3.12-slim-bookworm`, the one sqlmap and the attack box use), read-only, as user
  `65534:65534`, with every capability dropped, 128 MB of memory and no published port, no mount
  and no second network.
- It speaks **HTTP only**. Every request gets `200` with an empty body, the request body is never
  read, and there is no route that returns what was logged: Assay reads hits through
  `docker logs`, never through the network.
- It only ever runs on the run's `--internal` network, which has no route out. No flag and no
  configuration key accepts another URL, so the probe cannot reach a public callback service.
- For each GET query parameter ZAP found on the target's own origin whose name has a word of the
  closed list (`url`, `uri`, `link`, `src`, `dest`, `destination`, `redirect`, `return`, `next`,
  `callback`, `webhook`, `image`, `img`, `avatar`, `fetch`, `host`, `domain`, `site`, `proxy`,
  `feed`, `target`, `endpoint`) or whose value is an `http(s)` URL, Assay sends one GET with a fresh
  128-bit token in `http://assay-canary:8080/c/<token>`.
- A hit counts only when its path carries that token (`/c/<token>`, a path below it, or either with
  a query string the target added, such as `/c/<token>?x=1`) **and** its source address is one of the
  target's own compose services, read from Docker at that moment. A hit from Assay's own probe
  container or from anywhere else never counts.
- The first such hit is a `dast` finding, rule `canary-ssrf`, CWE-918, severity `medium`, state
  `needs_validation`. A second hit, with a new token, from a replay of the same request makes it
  `confirmed`. A callback proves that the server fetches a URL Assay chose, not that it can reach
  an internal resource, which is why the severity is `medium`.

## What it does not see

- **DNS-only callbacks.** A flaw that only resolves a name (some XXE, some SSRF filters, DNS
  exfiltration) never reaches the receiver, and the ledger says so
  (`canary: HTTP callbacks only; DNS-only callbacks are not seen`).
- Request bodies, JSON and form fields, headers (`Host`, `X-Forwarded-Host`) and cookies: v1 tests
  GET query parameters only.
- Parameters whose name and value do not look like a URL or host, and anything past the caps.

## Configuration

`run.canary` in `assay.yaml` (it is part of the run recipe, so a pull request's own recipe is not
trusted):

```yaml
run:
  canary: {max_params: 30, wait_seconds: 5, total_seconds: 300, hunt: false}
```

`hunt: true` also starts the receiver in an `assay hunt` session (AD-340, AD-360). The attack box
gets `CANARY_URL=http://assay-canary:8080`. A candidate the model reports with `oob_claim: true`
is replayed as usual (the exit code still decides), and each passing run is also asked whether
the target called `$CANARY_URL/c/$CANARY_TOKEN` with that run's own token, which only the replay
box knows. The answer labels the finding in `poc.oracle` (`check: canary_callback`):
`corroborated` (every passing run had a callback from a target service), `not_corroborated`
(`no_callback`) or `no_oracle` (`canary_unavailable`, the receiver could not start or died). The
model cannot read hits during the hunt. A hit while the target was stopped is ignored and noted.
It is off by default and not proven against a real Docker run.

`max_params` 1 to 100, `wait_seconds` 1 to 30, `total_seconds` 30 to 1800; an unknown key or a
value outside the range is a usage error (exit 2). The caps appear in the ledger notes. A recipe
that already uses the name `assay-canary` (service, container name, hostname or network alias)
makes the tool `failed`.

## Reading the result

- The ledger entry `canary` / `dast` is `ran` only when every selected parameter was tested to an
  answer. A skipped, untested or failed-to-send parameter, a full receiver log or a dead receiver
  make it `failed: incomplete: ...`, which exits 3 unless the gate fails first. A `failed` or
  `skipped` canary is shown as `canary: not run: <reason>` in the report and the pull request
  comment; it is never a clean verdict for SSRF.
- A finding reads: "The target made an HTTP request to Assay's own receiver after parameter
  `<param>` was set to its address." A `needs_validation` one adds that one callback was seen and
  the replay did not repeat it.
- The run directory holds `tools/canary.out` and `dast/canary/hits.jsonl` (validated hits with a
  closed header list, masked by the run's redactor). The hit log is untrusted input: it is bounded
  to 2 MiB and 2000 lines, and the receiver itself stops recording at 1000 hits and 20 per path.

## Status: opt-in

`canary` is not in the default tool list and not in `tools: all`. The receiver is proven with a
fake Docker in the test suite; a real run on Juice Shop and crAPI, which proves that the alias
resolves from a target container on an internal network, is not recorded yet. Until it is, the
tool stays opt-in. `assay doctor` lists the receiver's image (the pinned runner image) in
`container_tools` as optional.

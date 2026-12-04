# The GPU box is a proving API: witness in, proof out

`z6m_prove_server` runs on the GPU box and serves leaf, fold, wrap and verify jobs over HTTP for one or more provers (`zisk`, later `airbender`). It runs the same `ZiskBackend` and leaf executor code as the driver's local mode. The driver and the live loop reach it with `--backend zisk --prover-url http://127.0.0.1:8080 [--prover zisk]` through an SSH tunnel. Runbook: `live_proving.md`.

| Prover | Backend | GPUs (owner decision 2026-12-04) | State |
|---|---|---|---|
| `zisk` | `ZiskBackend`, ZisK 1.4.0-alpha blake3, pilfflonk wrap | GPU 0 only, `CUDA_VISIBLE_DEVICES=0`, no spanning | Built |
| `airbender` | Line AB's backend | GPU 1 | Not built: `make_backend("airbender")` returns a "not built" error and the server refuses `--prover airbender:1` until line AB adds it |

## The transport is plain HTTP on loopback

Auth: no authentication: the service binds 127.0.0.1 only and is reached through the SSH tunnel.

| Item | Value |
|---|---|
| Protocol | HTTP/1.1, no TLS |
| Bind | `--listen` (default `127.0.0.1:8080`); a non-loopback address is a usage error (exit 2) |
| `Host` header | Must be `127.0.0.1` or `localhost`, any port, else 400. The tunnel's local port may differ from the server port |
| `Content-Type` | `application/octet-stream` on `/v1/leaf`; `application/json` on `/v1/fold`, `/v1/wrap`, `/v1/verify` |
| Body size | `/v1/leaf`: `--max-body-mib` (default 512). JSON bodies: 64 KiB |
| Metadata | JSON; proofs and witnesses are binary |
| Errors | Any non-2xx carries `{"error": "<text>"}` |
| Keep-alive | HTTP/1.1 persistent connections: a connection idles at most 5 s and serves at most 100 requests (health `keepAlive`). An idle connection gives its handler thread up at once when another connection waits, so idle clients never starve new ones. 32 handler threads |
| `Content-Encoding` | `/v1/leaf` only: `zstd` when the server is built with zstd (CMake `ZILK_ROLLUP_ZSTD`, default `AUTO`: on when `zstd.h` and libzstd are found, for example with `libzstd-dev`; `ON` requires them) (health `encodings` lists `zstd`). The frame must carry its content size; the decoded body is capped at `--max-body-mib` and at 8 times the encoded size (MFBD compresses about 2x), else 400. Decoded bytes of all requests in flight share a budget of twice `--max-body-mib`; a body that would pass it gets 503 and the client retries. The job id hashes the decoded body, so a compressed and a plain upload of one witness are the same job |

| Status | Transport cause |
|---|---|
| 400 | Malformed request line, bad or repeated `Content-Length`, repeated or non-loopback `Host`, header over 64 KiB |
| 408 | Header not complete in 10 s; body not complete in 30 s + 1 s per MiB; body slower than 256 KiB/s over any trailing 10 s |
| 411 | POST without `Content-Length` |
| 413 | `Content-Length` over the body cap of the path |
| 415 | Wrong `Content-Type` for the path; a `Content-Encoding` other than `zstd`, or `zstd` on a server built without it |
| 501 | Any `Transfer-Encoding` (chunked bodies are not supported) |
| 503 | More than 64 connections waiting for a handler thread, or the server is stopping |

## Every endpoint has one shape

| Method, path | Request | Response | Status codes |
|---|---|---|---|
| `GET /v1/health` | none | `{zisk, ziskVersionLine, expectedZiskVersion, tool, gpus:[{index, model, memMiB}], workers, queue:{queued, running}, gpuResident, provers:[{name, tool, real, gpus, keysFingerprint, keys, leafElfSha256, queue:{queued, running}, residentConfigured, gpuResident, residentPid, residentPids}], keys:{leafProgramVK, leafRootC, recurserVK}, leafElfSha256, provingKey, provingKeySnark, hardware, hardwareId, encodings, longPoll:{maxWaitS, maxConcurrent}, keepAlive:{idleMs, maxRequests}, warning?}`; each `provers[]` entry also has `residentDisabled` (true after a deterministic resident start failure, version mismatch, a bad ready line or one over 1 MiB, or after 3 failed starts in a row; jobs then run one-shot without retrying the start) and `residentStartError` (the last start failure or null; a start timeout, an exit before the ready line or a fork or socket error is retried after a back-off of 30 s, then 60 s, with jobs one-shot meanwhile); the top-level `tool`, `keys` and `queue` are the `zisk` prover's. Each `provers[]` entry carries its own `keys` and `leafElfSha256`; the client for a non-zisk prover refuses an entry without them and never reads the top-level keys. A server refuses to start a prover whose backend publishes no keys | 200 |
| `POST /v1/leaf?prover=zisk&chainId=100&block=N&elfSha256=0x..` | Body: one block's MFBD witness bundle, raw and unframed; the server frames it as the driver writes `zisk.input`. `prover` defaults to `zisk` | `{jobId, state}` | 202 new or pending, 200 already done, 400 (unknown or unconfigured prover, chain id not 100 or 10200, block not positive, `elfSha256` differs from the server's leaf ELF, body not MFBD), 503 stopping |
| `POST /v1/fold` | `{"a": jobId, "b": jobId}`: leaf or fold jobs on this server, same chain, `a` the earlier adjacent range | `{jobId, state}` | 202, 200, 400 (unknown, non-adjacent, wrap or cross-chain inputs), 503 |
| `POST /v1/wrap` | `{"job": jobId}`: a leaf or fold job | `{jobId, state}` | 202, 200, 400, 503 |
| `POST /v1/verify` | `{"job": jobId}` | `{jobId, state}`: verify is a queued job; poll it, then read its result | 202, 200, 400, 503 |
| `GET /v1/jobs/{id}?wait=S` | Long poll: answers when the job's state or stage changes, or after `S` seconds (capped at 30, health `longPoll.maxWaitS`); without `wait` it answers at once. Over 16 concurrent long polls (health `longPoll.maxConcurrent`, half the handler threads) it answers 503 at once and the client retries after its poll interval | Same as below | 200, 404, 503 |
| `GET /v1/jobs/{id}` | none | `{jobId, kind, prover, state, stage, chainId, from, to, gpu, tool, real, resident, hardwareId, submittedAt, startedAt, endedAt, stageMs:{queue, start, execute, prove, ...}, proveMs, proofBytes, proofSha256, steps, error, logTail, endedAtMs, endedAgoMs, serverUploadMs, uploadBytes, bodyBytes}`; absent values are `null`. `endedAgoMs` is server time since the job ended (the client's poll gap); `serverUploadMs` the time from request start to full body; `uploadBytes` the bytes on the wire, `bodyBytes` after decoding | 200, 404 unknown id |
| `GET /v1/jobs/{id}/result` | none | Leaf, fold, wrap: the artifact manifest (`kind, prover, programVk, rootC, publics` (256-byte hex), `isAggregate, tool, real, proofBytes, proveMs`) plus `jobId` and `proofSha256`, and for wrap jobs `calldata` (`wrapperId` `pilfflonk`, `publicValues` 256-byte hex, `proof` 211 words (blake3; 69 for poseidon1), `proofBytes` the same bytes as one hex string, `isAggregate`). Verify: `{jobId, kind: "verify", job, ok, error}`, `error` `null` when `ok` | 200, 404, 409 not done, 500 artifact missing |
| `GET /v1/jobs/{id}/proof` | none | Binary proof: leaf and fold the ZisK 1.4 STARK file (flat u64 words, about 412.8 KB), wrap the pilfflonk SNARK file (`ZISKPLNK` + bincode, about 520.8 KB). Its sha256 is `proofSha256` (`0x` hex) | 200, 404, 409, 500 |
| Any other path or method | | `{"error": ...}` | 404 no route, 405 wrong method |

| Endpoint | curl |
|---|---|
| health | `curl -s http://127.0.0.1:8080/v1/health \| jq .` |
| leaf | `curl -s -X POST -H 'Content-Type: application/octet-stream' --data-binary @block.mfbd "http://127.0.0.1:8080/v1/leaf?prover=zisk&chainId=100&block=49612127&elfSha256=$ELF_SHA"` |
| fold | `curl -s -X POST -H 'Content-Type: application/json' -d '{"a":"'$A'","b":"'$B'"}' http://127.0.0.1:8080/v1/fold` |
| wrap | `curl -s -X POST -H 'Content-Type: application/json' -d '{"job":"'$F'"}' http://127.0.0.1:8080/v1/wrap` |
| verify | `curl -s -X POST -H 'Content-Type: application/json' -d '{"job":"'$W'"}' http://127.0.0.1:8080/v1/verify` |
| status | `curl -s http://127.0.0.1:8080/v1/jobs/$ID \| jq -c '{state, stage, gpu, error}'` |
| result | `curl -s http://127.0.0.1:8080/v1/jobs/$ID/result \| jq .` |
| proof | `curl -s -o proof.bin http://127.0.0.1:8080/v1/jobs/$ID/proof` |

`block.mfbd` is `<store>/<chain>/jobs/block/<n>/block.mfbd` from any driver run. `ELF_SHA` is the server's `leafElfSha256`: `ELF_SHA=$(curl -s http://127.0.0.1:8080/v1/health | jq -r .leafElfSha256)`.

## A job id is the hash of its content

| Item | Rule |
|---|---|
| Job id | Lowercase hex sha256 (64 characters, no `0x`) over `kind \|\| 0x00 \|\| canonical params JSON \|\| 0x00 \|\| body` |
| Leaf params | `{block, chainId, elfSha256, prover}`; body the MFBD bytes |
| Fold, wrap, verify | Params and body name the input job ids; the prover is inherited from the inputs (fold inputs must share one prover, else 400) |
| Consequence | The same content always gives the same id, on any server with the same keys and ELF |

## A job moves through four states

| State | Meaning |
|---|---|
| `queued` | Waiting for a GPU worker. Leaf jobs run first in, first out; fold, wrap and verify wait for their inputs |
| `running` | `stage` names the step: `execute` (emulator publics), `prove`, `inspect`, `verify`, `aggregate`, `wrap`, `export` |
| `done` | Result and proof available |
| `failed` | `error` text and `logTail` |

| GPU scheduling | Value |
|---|---|
| Workers | One per GPU listed in each `--prover NAME:GPUS` (for example `--prover zisk:0 --prover airbender:1`); a worker takes only its prover's jobs |
| Environment | Every child of a worker runs with `CUDA_VISIBLE_DEVICES=<i>` and `CUDA_DEVICE_ORDER=PCI_BUS_ID` |
| ZisK | GPU 0 only. One ZisK process holds about 41.6 GB of a 48 GB card, so two cannot share a GPU; spanning two GPUs cuts single-proof latency only, one worker per GPU gives 1.5x throughput (measured, `live_proving.md` "Measured on the GPU box") |
| Resident ZisK | With `--zisk-resident PATH`, the worker starts `PATH resident ...` (`z6m_prover_zisk resident`, JSON lines on stdin and stdout, no port) at its first job, reuses it for later jobs and closes its stdin after `--zisk-resident-idle-s` (default 30; 0 stops it as soon as the queue drains), which frees the GPU. Its first stdout line must be `{"ready":true,"ms":N,"zisk":"<expected version>"}` within 300 s at the first start and 60 s at a retry, extended by 30 s at a time (to 900 s) while its log grows; a reply line over 1 MiB fails the job. It is restarted once if it dies or fails the handshake, then the job falls back to one-shot `cargo-zisk` (the resident is stopped first on a GPU worker). Checks are the same as one-shot |
| Report | `workers` and `provers[]` in health (`gpuResident`, `residentPid` per prover), `prover`, `gpu` and `resident` per job |

## Resubmission is idempotent and survives restarts

| Case | Behaviour |
|---|---|
| Submit an existing id, `queued`, `running` or `done` | Same job returned (202, or 200 when done); nothing is proved twice |
| Submit an existing `failed` id | The job is queued again |
| Submit a `done` verify job whose `ok` is not `true` | The verify runs again |
| Submit a `done` job proved under other keys | The job is queued again |
| Restart without a prover that has queued or running jobs | Those jobs fail with `prover 'X' is not served after the restart`; `done` jobs stay; fold and wrap of them get 400 |
| Server restart | Jobs persist under `--jobs-dir` (`<id>/meta.json`, inputs, outputs, `log/`); finished results survive |
| Server keys changed at restart | `done` jobs proved under another keys fingerprint become `failed` with `stale: server keys changed` |
| Job running at restart or shutdown | Becomes `failed` with error `server restarted` or `server stopped`; resubmission re-queues it |
| Dropped tunnel during a job | The job keeps running; the client polls again once the tunnel is back |

| Keys fingerprint input (one fingerprint per prover) | Source |
|---|---|
| Prover name | `--prover` |
| Leaf program VK, leaf rootC, recurser VK | Configured keys |
| `keys.json` content (`zisk`, `hash`, `snark`, `pilfflonkVk` included) | `--keys-json`, when given |
| Pilfflonk verkey content | `<proving-key-snark>/final/provingKey/final/pilfflonk/pilfflonk.vkey.json` |
| Proving key paths, aggregation TOML content | `--proving-key`, `--proving-key-snark`, `--aggregation-toml` |
| ZisK version line | `cargo-zisk --version` |

## The tunnel is one SSH forward in a restart loop

```
rollup/scripts/prover_tunnel.sh --host H --port P --identity FILE --known-hosts FILE [--local-port 8080] [--log FILE]
```

| Flag | Default | Meaning |
|---|---|---|
| `--host` | required | GPU box host name or IP |
| `--port` | required | GPU box SSH port |
| `--identity` | required | Private key file, passed as `-i` |
| `--known-hosts` | required | Known-hosts file, passed as `UserKnownHostsFile` |
| `--local-port` | 8080 | Local end, `127.0.0.1:N` |
| `--remote-port` | 8080 | `z6m_prove_server` port on the box's 127.0.0.1 |
| `--user` | `root` | SSH user |
| `--log` | stderr only | Appends log lines and ssh output here |
| `--backoff-s` | 1 | First restart delay in decimal seconds, at least 1, doubled per restart |
| `--max-backoff-s` | 60 | Backoff cap, at least `--backoff-s` |
| `--max-restarts` | 0 (never stop) | Exit 1 after this many restarts |
| `--ssh` | `ssh` on `PATH` | SSH binary |
| `--cipher` | ssh's choice | Forces one cipher, passed as `-c`, for example `aes128-gcm@openssh.com` |

The ssh line it runs:

```
ssh -F /dev/null -p P -i FILE -o IdentitiesOnly=yes -o UserKnownHostsFile=FILE -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o Compression=no -o LogLevel=DEBUG1 [-c CIPHER] -N -L 127.0.0.1:<local-port>:127.0.0.1:<remote-port> root@H
```

Compression stays off: leaf bodies are zstd already. `LogLevel=DEBUG1` is only for the key exchange line: the script logs `negotiated server->client cipher: ...` (and client->server) per connection and drops the other debug lines.

`rollup/scripts/measure_tunnel.sh --workdir DIR [--prover-url URL] [--sample FILE.mfbd] [--host H --port P --identity FILE --known-hosts FILE [--cipher C]]` measures the link: scp of 3 MB and 30 MB each way (with `--host`), the negotiated cipher, a timed 30 MB leaf POST with a wrong `elfSha256` (the server reads the body, then answers 400), the same POST zstd-compressed when the server lists `zstd`, and whether `zstd` exists on each side. It prints a markdown table.

| Behaviour | Detail |
|---|---|
| Busy local port | Refused before ssh starts (exit 2); checked with `ss`, else by connecting through `/dev/tcp` |
| Paths with whitespace or `%` | `--identity`, `--known-hosts` refused (exit 2): ssh splits `-o` values and expands `%` |
| ssh exits | Restarted after the backoff; the backoff resets after a run of 60 s or more |
| SIGTERM, SIGINT, SIGHUP | Stops ssh (or the backoff sleep), logs `stopped`, exits 0; ssh still alive 5 s after SIGTERM gets SIGKILL |
| SSH config | `-F /dev/null` and explicit files: never reads `~/.ssh` |
| Usage or bad input | Exit 2 |

## The client is the driver's remote zisk backend

`--backend zisk --prover-url http://127.0.0.1:PORT` selects `RemoteZiskBackend`. Local ZisK tools are not needed; local mode stays unchanged when `--prover-url` is absent.

| Flag | Default | Meaning |
|---|---|---|
| `--prover-url` | none | `http://HOST[:PORT]`, no path, no TLS |
| `--prover` | `zisk` | Prover name sent as `prover=` on `/v1/leaf`; the server must list it in health `provers` |
| `--prover-url-allow-remote` | off | Accepts a non-loopback host; otherwise only `127.x`, `localhost`, `::1`. The `Host` header stays `127.0.0.1:PORT`, so only a loopback-forwarding proxy can answer |
| `--prover-poll-ms` | 2000 | Job status poll interval when the server has no long poll; with `longPoll` in health each poll is `?wait=20` |
| `--prover-max-proof-mib` | 64 | Cap on a downloaded proof; JSON replies are capped at 1 MiB |
| `--zisk-host` | `z6m_prover_zisk` on `PATH` | Local `inspect` of each fetched leaf and fold proof |
| `--remote-no-local-inspect` | off | Skips the local inspect even when `z6m_prover_zisk` is available |
| `--zisk-timeout-s` | 3600 | Deadline per job, queue time included |
| `--keys-json`, `--leaf-elf` | required (`--leaf-elf` or `leafElfSha256` in `keys.json`) | The local keys and ELF hash the server must match |

| Check | When | Refusal |
|---|---|---|
| Health has a non-empty `tool`, `hardwareId` and `leafElfSha256` | Start, `GET /v1/health` | Backend not constructed |
| `leafProgramVK`, `leafRootC`, `recurserVK` equal local `keys.json` | Start | Backend not constructed |
| `leafElfSha256` equals the local `--leaf-elf` sha256 (or `keys.json`) | Start | Backend not constructed |
| Leaf: `kind` leaf, not aggregate, `programVk`, `rootC`, publics equal the local emulator stream, one block, terminal = block | After the job | Leaf fails |
| Fold: `kind` fold, aggregate, `programVk` = `rootC` = recurser VK, publics equal the C++ fold rule | After the job | Fold fails |
| Wrap: `kind` wrapped, keys and publics equal the input artifact, calldata `wrapperId` `pilfflonk`, `publicValues`, `isAggregate` and 211 (or 69) proof words equal to `proofBytes` | After the job | Wrap fails |
| Fetched proof bytes hash to the result's `proofSha256`; `proofBytes` is the fetched size | Every proof download | Stage fails |
| Local inspect (when on): kind (`vadcop_final`, `recurser`), `programVk`, `rootC`, publics of the fetched file equal the result | Leaf and fold | Stage fails |
| Fresh fold and wrap pass a remote verify job | After the job | Stage fails |
| Verify: result `kind` is `verify`, `job` is the artifact's job, `ok` is `true`; the local proof file (and wrap proof words) equal the server's bytes | Every verify | Verify fails |

| Limit | Value |
|---|---|
| Status polls, JSON posts and fetches | 30 s per request, reply at most 1 MiB |
| Leaf upload, proof download | 60 s + 2 s per MiB per request, proof at most `--prover-max-proof-mib` |
| `Content-Length` over the cap | Refused before the body is read |
| `Transfer-Encoding` in a reply | Refused |
| Stop request (SIGTERM, watchdog) | Ends a request within 250 ms |

| Retry | Rule |
|---|---|
| Transport errors and 5xx on posts and fetches | Retried for 60 s |
| A 4xx, including one sent before the upload finished | Not retried; the stage fails with that status |
| Transport errors and 5xx while polling | Retried until the job deadline |
| Job `failed` with `server restarted` or `server stopped`, or 404 | Posted again, at most 3 times, then one poll interval of pause; the same content gives the same id, so a finished job is never proved twice |
| Any other failure or 4xx | Job fails with the server's `error` and the last 400 bytes of `logTail` |

| Transfer | Detail |
|---|---|
| Connections | Status polls, result and proof fetches reuse keep-alive connections (at most 2 idle, each at most 4 s old); a reused connection that fails before the first reply byte is retried once on a fresh one. Leaf uploads use their own connection |
| Compression | zstd level 3 on the leaf body when the client is built with zstd (`ZILK_ROLLUP_ZSTD`, default `AUTO`) and health lists `zstd` in `encodings`; otherwise the plain body |
| Upload ahead | While block N proves, block N+1 is executed, framed and uploaded, so the server queue holds the next job (one ahead). `--no-pipeline` turns it off |
| Fold verify | Runs while the next fold proves; the driver waits for it before writing the fold's tag. `--no-pipeline` turns it off |

| Leaf input | Detail |
|---|---|
| Body | The local `jobs/block/<n>/zisk.input`, unframed to the raw MFBD |
| Query | `chainId`, `block`, `elfSha256` |
| Fold, wrap inputs | The remote job ids in the input manifests |

## A range of 10 is 10 block proof jobs, 9 fold jobs and one wrap

The live loop submits one `/v1/leaf` job per block as the block arrives (a block proof), so proving keeps pace block by block. When 10 consecutive blocks are proven, the range job posts the folds of a pairwise tree (levels 10, 5, 3, 2, 1: 9 `/v1/fold` jobs, ZisK 1.4 `aggregate` is binary) and one `/v1/wrap` of the root (the range proof), then settles once. Block jobs run with `--stop-after leaf` and never post a fold or wrap. Measured through the API (GPU-C, one-shot, GPU 0, Gnosis 49616613..49616622): block proofs 27.1 to 29.0 s each driver-side, folds 17.4 to 18.3 s each, wrap 22.4 s; the range proof was accepted on a local anvil at 473,576 gas. With the resident prover a fold is about 0.17 s.

| Job | Per range of 10 | Posted when |
|---|---|---|
| `/v1/leaf` | 10 | Each block, at the tip |
| `/v1/fold` | 9 | The range is complete |
| `/v1/wrap` | 1 | After the root fold |
| `/v1/verify` | 10 (one per fold and the wrap) | After each fresh fold or wrap |

## The client trusts the server for proving, and checks what it can

| Property | Checked by the client | Trusted to the server |
|---|---|---|
| Keys and ELF | Health keys and `leafElfSha256` equal the local ones | That the server proves with them |
| Result metadata | Kind, keys, publics against the local emulator stream and the C++ fold rule | |
| Proof bytes | sha256 against `proofSha256`; byte equality on every verify | |
| Proof content | With local inspect: kind, keys and publics read from the proof file itself | Without local inspect: that the file matches its metadata |
| Proof validity | | `cargo-zisk verify` runs on the server (verify jobs); pilfflonk proofs are checked again on chain by the verifier contract |
| Final check | The on-chain `ZiskVerifier` (blake3, through `ZiskVerifierAdapter` and `GnosisRangeVerifier`) | Nothing: a forged or mismatched proof reverts `InvalidProof` (measured on anvil with the box's calldata) |

Local mode runs inspect and verify on the same host as the prover. Remote mode with local inspect checks the same fields from the downloaded bytes; it does not run the STARK verifier locally. Without local inspect, a server that lies about a leaf or fold is caught only by the on-chain pilfflonk verification of the final wrap. The on-chain verifier is the final check in every mode.

## Remote runs add fields to manifests, events and status

| Record | Added fields |
|---|---|
| Proof store manifests (same layout as local mode) | `prover`, `tool`, `real`, `proofBytes`, `proveMs`, `gpu`, `hardwareId`, plus `remoteJob` (64 hex, checked on load), `remoteStageMs`, `localInspect`, and `timing` (the stage timers of the driver doc, ms and bytes) |
| Driver job events | `prover`, `tool`, `real`, `proofBytes`, `proveMs`, `gpu`, `hardwareId` (the server's), plus `remoteJob`, `remoteStageMs`, `localInspect`, `resident` |
| `<store>/hardware.json` | The server's `hardware`, plus `proverUrl` and the local probe under `local` |
| Live loop `status.json` | `proverUrl` |
| Live loop events | Leaf: `remoteStageMs` summed per key over the blocks, `remoteJobs` listing every block's job when the range has more than one block |
| Live loop watchdog | Adds 300 s (`REMOTE_MARGIN_S`) to the ZisK timeout per remote job; fold and wrap count two jobs (the job and its verify) |
| Proving dashboard and the gno-proofs tracker | Per range the prover, remote job id, GPU index and remote stage times; hardware line "remote prover via URL"; REAL only when the event's `real` is `true` (the backend sets it only for a known real tool string) |

| Event and manifest field | Meaning |
|---|---|
| `prover` | `zisk` or `airbender` |
| `tool` | `mock`, `fake`, or the real tool version, for example `cargo-zisk 1.4.0-alpha` |
| `real` | `true` only for a known real tool |
| `proofBytes` | Size of the stage's proof file (leaf and fold STARK file, wrap SNARK file) |
| `proveMs` | Wall time of the external proving commands |
| `gpu` | GPU index that ran the job |
| `hardwareId` | `host:<hostname>/gpu:<model>x<count>/cuda:<ver>` of the proving host |

## The server takes the backend's flags

```
z6m_prove_server --jobs-dir DIR [--listen 127.0.0.1:8080] [--prover NAME:GPUS]... [--max-body-mib 512] [--zisk-version V]
  [--zisk-resident PATH] [--zisk-resident-idle-s N]
  --leaf-cmd PATH [--leaf-arg ARG]... [--allow-fake-leaf] [--leaf-timeout SECONDS]
  --zisk-cli PATH --zisk-dev-cli PATH --zisk-host PATH --leaf-elf PATH [--aggregation-toml PATH]
  (--keys-json FILE | --leaf-vk HEX --root-c HEX --recurser-vk HEX)
  [--proving-key DIR] [--proving-key-snark DIR] [--gpu] [--zisk-timeout-s N]
```

| Flag | Default | Meaning |
|---|---|---|
| `--jobs-dir` | required | Job store, survives restarts |
| `--listen` | `127.0.0.1:8080` | Loopback only |
| `--prover NAME:GPUS` | `zisk:0` | Repeatable. `GPUS` is a comma list; one worker per GPU, each with its own backend config and keys fingerprint. `airbender` is refused until line AB builds it |
| `--max-body-mib` | 512 | Request body cap, 1 to 4096 |
| `--zisk-version` | `keys.json` `zisk`, else env `ZISK_VERSION`, else the compiled default `1.4.0-alpha` | Expected ZisK version. A `--version` line must carry it as one exact token (a leading `v` ignored), and 1.3.x is refused. An env `ZISK_VERSION` that differs from `keys.json` is ignored with a warning on stderr |
| `--zisk-resident`, `--zisk-resident-idle-s` | off, 30 | Resident ZisK prover: path of `z6m_prover_zisk`; idle seconds before its stdin is closed and the GPU freed |
| `--leaf-cmd`, `--leaf-arg` | required, none | Leaf executor (`rollup/leaf/z6m_zisk_leaf.sh`), as the driver's |
| `--allow-fake-leaf` | off | Fake leaf, proves nothing; tests only |
| `--leaf-timeout` | 600 s | Leaf executor limit |
| `--zisk-cli`, `--zisk-dev-cli`, `--zisk-host`, `--leaf-elf`, `--aggregation-toml` | `--leaf-elf` required | As the driver's zisk backend |
| `--keys-json` or `--leaf-vk`, `--root-c`, `--recurser-vk` | required | Real keys |
| `--proving-key`, `--proving-key-snark`, `--gpu`, `--zisk-timeout-s` | as the driver | As the driver's zisk backend; timeout 3600 s per command. `--gpu` without `--prover` or `--gpus` runs zisk on GPU 0 |

| Exit | Meaning |
|---|---|
| 128 + signal | Stopped by SIGINT (130), SIGTERM (143) or SIGHUP (129) |
| 1 | Runtime error |
| 2 | Usage or configuration |

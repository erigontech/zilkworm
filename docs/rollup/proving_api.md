# The GPU box is a proving API: witness in, proof out

`z6m_prove_server` runs on the GPU box and serves block proof, fold, wrap and verify jobs over HTTP for one or more provers (`zisk` and `airbender`). It runs the same `ZiskBackend` and block executor code (`--guest-cmd`) as the driver's local mode. The driver and the live loop reach it with `--backend zisk --prover-url http://127.0.0.1:8080 [--prover zisk]` through an SSH tunnel. Runbook: `live_proving.md`.

| Prover | Backend | GPUs | State |
|---|---|---|---|
| `zisk` | `ZiskBackend`, ZisK 1.4.0-alpha blake3, pilfflonk wrap | Any free card of the pool (`--gpu-pool`), one card per process, no spanning | Built |
| `airbender` | `AirbenderBackend`, resident `z6m_prover_airbender prove-dir` per card | Any free card of the same pool | Built; block proofs only, fold, wrap and verify return an error |

## The transport is plain HTTP on loopback

Auth: no authentication: the service binds 127.0.0.1 only and is reached through the SSH tunnel.

| Item | Value |
|---|---|
| Protocol | HTTP/1.1, no TLS |
| Bind | `--listen` (default `127.0.0.1:8080`); a non-loopback address is a usage error (exit 2) |
| `Host` header | Must be `127.0.0.1` or `localhost`, any port, else 400. The tunnel's local port may differ from the server port |
| `Content-Type` | `application/octet-stream` on `/v1/block`; `application/json` on `/v1/fold`, `/v1/wrap`, `/v1/verify` |
| Body size | `/v1/block`: `--max-body-mib` (default 512). JSON bodies: 64 KiB |
| Metadata | JSON; proofs and witnesses are binary |
| Errors | Any non-2xx carries `{"error": "<text>"}` |
| Keep-alive | HTTP/1.1 persistent connections: a connection idles at most 5 s and serves at most 100 requests (health `keepAlive`). An idle connection gives its handler thread up at once when another connection waits, so idle clients never starve new ones. 32 handler threads |
| `Content-Encoding` | `/v1/block` only: `zstd` when the server is built with zstd (CMake `ZILK_ROLLUP_ZSTD`, default `AUTO`: on when `zstd.h` and libzstd are found, for example with `libzstd-dev`; `ON` requires them) (health `encodings` lists `zstd`). The frame must carry its content size; the decoded body is capped at `--max-body-mib` and at 8 times the encoded size (MFBD compresses about 2x), else 400. Decoded bytes of all requests in flight share a budget of twice `--max-body-mib`; a body that would pass it gets 503 and the client retries. The job id hashes the decoded body, so a compressed and a plain upload of one witness are the same job |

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
| `GET /v1/health` | none | `{zisk, ziskVersionLine, expectedZiskVersion, tool, gpus:[{index, model, memMiB, utilizationPct, memUsedMiB, temperatureC, powerW}], workers, queue:{queued, running}, gpuResident, gpuPool, rangeJobs:{retain, retainGb, clientTtlS, verifyThreads, maxSize, guestMaxBlocks (the guest's block cap, 64; `maxBlocksPerProof` is at most this), maxBlocksPerProof, batching, batchSteps, ranges:{state: count}}, provers:[{name, tool, real, gpus, keysFingerprint, keys, guestElfSha256, queue:{queued, running}, residentConfigured, gpuResident, residentPid, residentPids, gpuPool}], keys:{programVK, rootC, recurserVK}, guestElfSha256, allowListElf, provingKey, provingKeySnark, hardware, hardwareId, encodings, longPoll:{maxWaitS, maxConcurrent}, keepAlive:{idleMs, maxRequests}, warning?}`; each `provers[]` entry also has `residentDisabled` (true after a deterministic resident start failure, version mismatch, a bad ready line or one over 1 MiB, or after 3 failed starts in a row; jobs then run one-shot without retrying the start) and `residentStartError` (the last start failure or null; a start timeout, an exit before the ready line or a fork or socket error is retried after a back-off of 30 s, then 60 s, with jobs one-shot meanwhile); the top-level `tool`, `keys` and `queue` are the `zisk` prover's. Each `provers[]` entry carries its own `keys` and `guestElfSha256`; the client for a non-zisk prover refuses an entry without them and never reads the top-level keys. A server refuses to start a prover whose backend publishes no keys | 200 |
| `POST /v1/block?prover=zisk&chainId=100&block=N[&first=F]&elfSha256=0x..` | Body: the MFBD witness bundle of block `N`, raw and unframed; the server frames it as the driver writes `zisk.input`. With `first=F` below `N` the body is the K-bundle envelope of blocks `F..N` (K = N - F + 1, `mfbd_chain`, `public_inputs.md` "Multi-block input"). `block` is always the last block; `first` defaults to `block`. `prover` defaults to `zisk` | `{jobId, state}` | 202 new or pending, 200 already done, 400 (unknown or unconfigured prover, chain id not 100 or 10200, block not positive, `first` not positive or above `block`, K over `--max-blocks-per-proof`, K over 1 for a prover that is not `zisk`, a bundle count in the header that is not K, `elfSha256` differs from the server's block guest ELF, body not MFBD), 503 stopping |
| `POST /v1/program?elfSha256=0x..` | Body: a raw input for the server's guest program, as the program's ZisK stdin file (`.zin`), at most `--max-body-mib`. `elfSha256` is the sha256 of the server's `--guest-elf` | `{jobId, state}`; the job (kind `program`) proves on the zisk prover's card, wraps (pilfflonk) and exports in one run | 202, 200, 400 (`elfSha256` differs, empty body, no `zisk` prover), 415, 503 |
| `POST /v1/fold` | `{"a": jobId, "b": jobId}`: block proof or fold jobs on this server, same chain, `a` the earlier adjacent range | `{jobId, state}` | 202, 200, 400 (unknown, non-adjacent, wrap or cross-chain inputs), 503 |
| `POST /v1/wrap` | `{"job": jobId}`: a block proof or fold job | `{jobId, state}` | 202, 200, 400, 503 |
| `POST /v1/verify` | `{"job": jobId}` | `{jobId, state}`: verify is a queued job; poll it, then read its result | 202, 200, 400, 503 |
| `GET /v1/jobs/{id}?wait=S` | Long poll: answers when the job's state or stage changes, or after `S` seconds (capped at 30, health `longPoll.maxWaitS`); without `wait` it answers at once. Over 16 concurrent long polls (health `longPoll.maxConcurrent`, half the handler threads) it answers 503 at once and the client retries after its poll interval | Same as below | 200, 404, 503 |
| `GET /v1/jobs/{id}` | none | `{jobId, kind, prover, state, stage, chainId, from, to, firstBlock, lastBlock, blocks, members, mergedInto, gpu, tool, real, resident, hardwareId, submittedAt, startedAt, endedAt, stageMs:{queue, gpuLock, start, execute, prove, ...}, proveMs, proofBytes, proofSha256, steps, error, logTail, endedAtMs, endedAgoMs, serverUploadMs, uploadBytes, bodyBytes, range, elfSha256 (program jobs)}`; absent values are `null`. `endedAgoMs` is server time since the job ended (the client's poll gap); `serverUploadMs` the time from request start to full body; `uploadBytes` the bytes on the wire, `bodyBytes` after decoding | 200, 404 unknown id |
| `GET /v1/jobs/{id}/result` | none | Block proof, fold, wrap: the artifact manifest (`kind, prover, programVk, rootC, publics` (256-byte hex), `isAggregate, tool, real, proofBytes, proveMs`) plus `jobId` and `proofSha256`, and for wrap jobs `calldata` (`wrapperId` `pilfflonk`, `publicValues` 256-byte hex, `proof` 211 words (blake3; 69 for poseidon1), `proofBytes` the same bytes as one hex string, `isAggregate`). Verify: `{jobId, kind: "verify", job, ok, error}`, `error` `null` when `ok` | 200, 404, 409 not done (a `merged` job never has a result: follow `mergedInto` from `GET /v1/jobs/{id}` to the batch job), 500 artifact missing |
| `GET /v1/jobs/{id}/result` of a program job | none | `{kind: "program", prover, programVk, rootC, publicValues (512-byte hex), proofBytes (211 words as hex, the on-chain proof), snarkBytes, steps, proveMs, wrapMs, exportMs, resident, tool, jobId, proofSha256, gpu, hardwareId, real, stageMs}` | 200, 404, 409, 500 |
| `GET /v1/jobs/{id}/proof` | none | Binary proof: block proof and fold the ZisK 1.4 STARK file (flat u64 words, about 412.8 KB), wrap the pilfflonk SNARK file (`ZISKPLNK` + bincode, about 520.8 KB). Its sha256 is `proofSha256` (`0x` hex) | 200, 404, 409, 500 |
| Any other path or method | | `{"error": ...}` | 404 no route, 405 wrong method |

| Endpoint | curl |
|---|---|
| health | `curl -s http://127.0.0.1:8080/v1/health \| jq .` |
| block proof (`/v1/block`) | `curl -s -X POST -H 'Content-Type: application/octet-stream' --data-binary @block.mfbd "http://127.0.0.1:8080/v1/block?prover=zisk&chainId=100&block=49612127&elfSha256=$ELF_SHA"` |
| block proof of 3 blocks | `mfbd_chain chain.mfbd b127.mfbd b128.mfbd b129.mfbd`, then `curl -s -X POST -H 'Content-Type: application/octet-stream' --data-binary @chain.mfbd "http://127.0.0.1:8080/v1/block?prover=zisk&chainId=100&first=49612127&block=49612129&elfSha256=$ELF_SHA"` |
| fold | `curl -s -X POST -H 'Content-Type: application/json' -d '{"a":"'$A'","b":"'$B'"}' http://127.0.0.1:8080/v1/fold` |
| wrap | `curl -s -X POST -H 'Content-Type: application/json' -d '{"job":"'$F'"}' http://127.0.0.1:8080/v1/wrap` |
| verify | `curl -s -X POST -H 'Content-Type: application/json' -d '{"job":"'$W'"}' http://127.0.0.1:8080/v1/verify` |
| status | `curl -s http://127.0.0.1:8080/v1/jobs/$ID \| jq -c '{state, stage, gpu, error}'` |
| result | `curl -s http://127.0.0.1:8080/v1/jobs/$ID/result \| jq .` |
| proof | `curl -s -o proof.bin http://127.0.0.1:8080/v1/jobs/$ID/proof` |

`block.mfbd` is `<store>/<chain>/jobs/block/<n>/block.mfbd` from any driver run. `ELF_SHA` is the server's `guestElfSha256`: `ELF_SHA=$(curl -s http://127.0.0.1:8080/v1/health | jq -r .guestElfSha256)`.

## Stage timers name where a job's time went

`stageMs` on `GET /v1/jobs/{id}` and in range status holds integer milliseconds per stage. A stage that did not run on the path is absent. The driver copies these into its events as `<name>Ms` (`driver.md`, "Stage timers ride on the events and manifests").

| Timer | Covers |
|---|---|
| `queue` | From submit to a worker taking the job, minus `gpuLock` |
| `gpuLock` | Waiting for a free pool card (only with `--gpu-pool`) |
| `executeWait` | Waiting for the block executor, when the pre-execute thread has not finished the block |
| `preExecute` | Block executor run by the pre-execute thread ahead of the worker |
| `execute` | Block executor run by the worker (emulator publics) |
| `start` | Resident prover start, taken out of the `prove`, `aggregate` or `wrap` time it fell in |
| `prove` | `cargo-zisk prove` (block proof) |
| `inspect` | `z6m_prover_zisk inspect` on the result |
| `verify` | `cargo-zisk verify` (a verify job, or the check inside a job) |
| `aggregate` | `cargo-zisk aggregate` (fold) |
| `wrap` | pilfflonk wrap |
| `export` | `export-solidity-calldata` |

## Error codes are the same for every endpoint

| Status | Meaning | Examples |
|---|---|---|
| 200 / 202 | Done / accepted or pending | |
| 400 | Bad parameter or input | unknown or unconfigured `prover`; `chainId` not 100 or 10200; `block` or `first` not positive; a block proof span over `--max-blocks-per-proof`; `size` outside 1 to 10000; `elfSha256` differs from the server's; body not MFBD; bad `X-Block-Hash`; fold inputs not adjacent, cross-chain or cross-prover; input not a job on this server; `wait` not seconds |
| 404 | Unknown route, job, range or block outside the range | `no such job`, `no such range`, `a verify job has no proof` |
| 405 | Wrong method | `use GET`, `use POST`, `use PUT` |
| 409 | State conflict | job not done; range `dropped`, `failed` (hash unchanged) or not done; `keysFingerprint` differs; block has no witness yet |
| 415 | Bad `Content-Type` or `Content-Encoding` | `/v1/block` and `PUT block` need `application/octet-stream`; JSON endpoints need `application/json`; `zstd` without server support |
| 500 | Artifact missing on disk | `artifact manifest missing`, `calldata missing`, `wrapped artifact has no SNARK proof file` |
| 503 | Overloaded or stopping | `server is stopping`, `too many long polls; retry`, `zstd decode budget in use; retry` |

Transport statuses (408, 411, 413, 501) are in the transport table above.

## A job id is the hash of its content

| Item | Rule |
|---|---|
| Job id | Lowercase hex sha256 (64 characters, no `0x`) over `kind \|\| 0x00 \|\| canonical params JSON \|\| 0x00 \|\| body` |
| Block proof params | `{block, chainId, elfSha256, prover}`, plus `first` when K is over 1; body the MFBD bytes. A K = 1 request is byte-for-byte the request of the single-block API, so its id does not change |
| Batch block proof (made by a range job) | Params as a block proof with `first`; body the concatenated ids of the block jobs it replaced, in block order, so the same blocks batched again are the same job |
| Fold, wrap, verify | Params and body name the input job ids; the prover is inherited from the inputs (fold inputs must share one prover, else 400) |
| Consequence | The same content always gives the same id, on any server with the same keys and ELF |

## A job moves through four states, plus merged

| State | Meaning |
|---|---|
| `queued` | Waiting for a GPU worker. Block proof jobs run first in, first out; fold, wrap and verify wait for their inputs |
| `merged` | A range block job whose block is proved inside a batch block proof (`mergedInto` names the batch job, which holds the proof and result); it never runs, so a client that kept its job id polls `GET /v1/jobs/{id}`, reads `mergedInto`, then reads the batch job |
| `running` | `stage` names the step: `execute` (emulator publics), `prove`, `inspect`, `verify`, `aggregate`, `wrap`, `export` |
| `done` | Result and proof available |
| `failed` | `error` text and `logTail`. A job failed by an input job has `input job <id> failed: <that job's error>` (inner error cut at 300 bytes) |

| Server log (stderr) | Line |
|---|---|
| Job end | `<time> z6m_prove_server: job <id16> <prover> <kind> [blocks=<a>[-<b>]] <done\|failed\|merged> [total_ms=N] [stage_ms=k=N,...] [gpu=N] [into=<id16>] [error: <text, 400 bytes at most>]`; `total_ms` counts from queued to ended |
| Range end | `<time> z6m_prove_server: range <id16> <prover> blocks=<a>-<b> <failed\|dropped> cancelled_jobs=N error: <text>`; the jobs it cancels log no line of their own |

| GPU scheduling | Value |
|---|---|
| Pool | `--gpu-pool DIR --gpus 0,1`: the cards are shared with every process that uses `DIR/gpu<N>.lock`, as other GPU processes that take the same locks. No prover owns a card |
| Workers | One per pool card for each GPU prover; a worker takes only its prover's jobs |
| Taking a card | Only with a ready job: try the cards in `--gpus` order (else env `GPU_ORDER`, else `0,1`). A card whose lock this server already holds (its resident is up) and that no other worker uses comes first. Otherwise `flock(LOCK_EX\|LOCK_NB)` on `gpu<N>.lock`, then the memory check (`--gpu-mem-cmd`, default `nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits -i N`) must report under `--gpu-free-mib` (2000); else the lock is dropped and the next card tried. With no card free the worker waits `--gpu-pool-poll-ms` (3000) or until a card of this server comes back |
| Holding a card | A one-shot job holds the card from its start to its end. A resident prover holds the lock from its spawn to its exit, so the card stays locked while it holds GPU memory and is released when it exits on idle |
| Lock wait | Stage `gpuLock` in `stageMs` (not counted in `queue`); per card `lockWaits`, `lockWaitMs`, `lastLockWaitMs`, `lastMemUsedMiB`, `lastRefusal`, `locked`, `busy` in health `gpuPool.cards[]` |
| Without `--gpu-pool` | `--gpus 0,1 --gpu` or `--prover NAME:GPUS`: the same workers on cards no other process shares (no lock, no memory check) |
| Environment | Every GPU child runs with `CUDA_VISIBLE_DEVICES=<card taken>` and `CUDA_DEVICE_ORDER=PCI_BUS_ID`; the CPU verify of a range job runs with `CUDA_VISIBLE_DEVICES` empty |
| ZisK | One card per process. One ZisK process holds about 41.6 GB of a 48 GB card, so two cannot share a GPU; spanning two GPUs cuts single-proof latency only, one worker per GPU gives more throughput |
| Resident ZisK | One per card the server holds. With `--zisk-resident PATH`, the worker starts `PATH resident ...` (`z6m_prover_zisk resident`, JSON lines on stdin and stdout, no port) at its first job with `--proving-key` and `--proving-key-snark` (default `$ZISK_HOME/provingKey` and `$ZISK_HOME/provingKeySnark`, else under `~/.zisk`), reuses it for later jobs and closes its stdin after `--zisk-resident-idle-s` (default 30; 0 stops it as soon as the queue drains), which frees the GPU. Its first stdout line must be `{"ready":true,"ms":N,"zisk":"<expected version>"}` within 300 s at the first start and 60 s at a retry, extended by 30 s at a time (to 900 s) while its log grows; a reply line over 1 MiB fails the job. A start that ends before the ready line reports its exit code or signal and the first `error` line of this start's log in `residentStartError`. It is restarted once if it dies or fails the handshake, then the job falls back to one-shot `cargo-zisk` (the resident is stopped first on a GPU worker). Checks are the same as one-shot |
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
| Program VK, rootC, recurser VK | Configured keys |
| `keys.json` content (`zisk`, `hash`, `snark`, `pilfflonkVk` included) | `--keys-json`, when given |
| Pilfflonk verkey content | `<proving-key-snark>/final/provingKey/final/pilfflonk/pilfflonk.vkey.json` |
| Proving key paths, aggregation TOML content | `--proving-key`, `--proving-key-snark`, `--aggregation-toml` |
| ZisK version line | `cargo-zisk --version` |

## Program jobs prove a raw input with the server's guest program

A program job is one queue entry that runs `prove`, `wrap` and `export` back to back for one raw input of the server's guest program (`--guest-elf`), for example an `EEZ1` batch (`docs/rollup/eez_guest.md`). It is picked before block proofs (as folds are), never batched, and never joins a range.

| Item | Rule |
|---|---|
| Resident | The resident `z6m_prover_zisk resident --elf ELF` holds the guest program's ROM, keys, GPU buffers and the pilfflonk key; a job `{"op":"block","input","out"}` proves the input |
| Wrap | The resident's `wrap` op takes no program; it shares rootC and the pilfflonk key |
| Without a resident | One-shot `cargo-zisk prove -e ELF`, `cargo-zisk wrap --pilfflonk`, then `export-solidity-calldata` |
| Stage timers | `queue`, `gpuLock`, `start` (resident start, taken out of `prove`), `prove`, `wrap`, `export` |
| Checks | The server reports what `export-solidity-calldata` read; the client checks the program VK and public values (`rollup/eez_prover`, producer `zisk-resident`, which refuses to start without `--program-vk`) |
| Idempotence | The job id hashes `elfSha256` and the body: the same input is proved once |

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

Compression stays off: block proof bodies are zstd already. `LogLevel=DEBUG1` is only for the key exchange line: the script logs `negotiated server->client cipher: ...` (and client->server) per connection and drops the other debug lines.

| Behaviour | Detail |
|---|---|
| Busy local port | Refused before ssh starts (exit 2); checked with `ss`, else by connecting through `/dev/tcp` |
| Paths with whitespace or `%` | `--identity`, `--known-hosts` refused (exit 2): ssh splits `-o` values and expands `%` |
| ssh exits | Restarted after the backoff; the backoff resets after a run of 60 s or more |
| SIGTERM, SIGINT, SIGHUP | Stops ssh (or the backoff sleep), logs `stopped`, exits 0; ssh still alive 5 s after SIGTERM gets SIGKILL |
| SSH config | `-F /dev/null` and explicit files: never reads the user's ssh config or keys |
| Usage or bad input | Exit 2 |

## The client is the driver's remote zisk backend

`--backend zisk --prover-url http://127.0.0.1:PORT` selects `RemoteZiskBackend`. Local ZisK tools are not needed; local mode stays unchanged when `--prover-url` is absent.

| Flag | Default | Meaning |
|---|---|---|
| `--prover-url` | none | `http://HOST[:PORT]`, no path, no TLS |
| `--prover` | `zisk` | Prover name sent as `prover=` on `/v1/block` (block proof); the server must list it in health `provers` |
| `--prover-url-allow-remote` | off | Accepts a non-loopback host; otherwise only `127.x`, `localhost`, `::1`. The `Host` header stays `127.0.0.1:PORT`, so only a loopback-forwarding proxy can answer |
| `--prover-poll-ms` | 2000 | Job status poll interval when the server has no long poll; with `longPoll` in health each poll is `?wait=20` |
| `--prover-max-proof-mib` | 64 | Cap on a downloaded proof; JSON replies are capped at 1 MiB |
| `--zisk-host` | `z6m_prover_zisk` on `PATH` | Local `inspect` of each fetched block proof and fold proof |
| `--remote-no-local-inspect` | off | Skips the local inspect even when `z6m_prover_zisk` is available |
| `--zisk-timeout-s` | 3600 | Deadline per job, queue time included |
| `--keys-json`, `--guest-elf` | required (`--guest-elf` or `guestElfSha256` in `keys.json`) | The local keys and ELF hash the server must match |

| Check | When | Refusal |
|---|---|---|
| Health has a non-empty `tool`, `hardwareId` and `guestElfSha256` | Start, `GET /v1/health` | Backend not constructed |
| `programVK`, `rootC`, `recurserVK` equal local `keys.json` | Start | Backend not constructed |
| `guestElfSha256` equals the local `--guest-elf` sha256 (or `keys.json`) | Start | Backend not constructed |
| Block proof: `kind` block proof, not aggregate, `programVk`, `rootC`, publics equal the local emulator stream, one block, terminal = block | After the job | Block proof fails |
| Fold: `kind` fold, aggregate, `programVk` = `rootC` = recurser VK, publics equal the C++ fold rule | After the job | Fold fails |
| Wrap: `kind` wrapped, keys and publics equal the input artifact, calldata `wrapperId` `pilfflonk`, `publicValues`, `isAggregate` and 211 (or 69) proof words equal to `proofBytes` | After the job | Wrap fails |
| Fetched proof bytes hash to the result's `proofSha256`; `proofBytes` is the fetched size | Every proof download | Stage fails |
| Local inspect (when on): kind (`vadcop_final`, `recurser`), `programVk`, `rootC`, publics of the fetched file equal the result | Block proof and fold | Stage fails |
| Fresh fold and wrap pass a remote verify job | After the job | Stage fails |
| Verify: result `kind` is `verify`, `job` is the artifact's job, `ok` is `true`; the local proof file (and wrap proof words) equal the server's bytes | Every verify | Verify fails |

| Limit | Value |
|---|---|
| Status polls, JSON posts and fetches | 30 s per request, reply at most 1 MiB |
| Block witness upload, proof download | 60 s + 2 s per MiB per request, proof at most `--prover-max-proof-mib` |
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
| Connections | Status polls, result and proof fetches reuse keep-alive connections (at most 2 idle, each at most 4 s old); a reused connection that fails before the first reply byte is retried once on a fresh one. Block witness uploads use their own connection |
| Compression | zstd level 3 on the block witness body when the client is built with zstd (`ZILK_ROLLUP_ZSTD`, default `AUTO`) and health lists `zstd` in `encodings`; otherwise the plain body |
| Upload ahead | While block N proves, block N+1 is executed, framed and uploaded, so the server queue holds the next job (one ahead). `--no-pipeline` turns it off |
| Fold verify | Runs while the next fold proves; the driver waits for it before writing the fold's tag. `--no-pipeline` turns it off |

| Block proof input | Detail |
|---|---|
| Body | The local `jobs/block/<n>/zisk.input`, unframed to the raw MFBD |
| Query | `chainId`, `block`, `elfSha256` |
| Fold, wrap inputs | The remote job ids in the input manifests |

## A range of 10 is one to ten block proofs, folds between them and one wrap

Live setting: `--range-batch-min 10`, so a ZisK range is one 10-block proof and one wrap, with no fold. Ten block proofs and nine folds is the setting with `--range-batch-min 1` and a card that proves each block alone, not the default of the live system.

The live loop sends each block of a range as it arrives. The server proves every pending block of the range together when a card frees up (a block proof of K blocks, K = 1 when one block is waiting). When all 10 blocks are covered, the range job posts the folds of the block proofs (`/v1/fold`, ZisK 1.4 `aggregate` is binary) and one `/v1/wrap` of the root (the range proof), then settles once. With P block proofs a range has P - 1 folds; a range proved as one block proof has no fold and its wrap is of the block proof itself (`isAggregate` false, the program VK on chain). Block proof runs of the live loop's single-block mode use `--stop-after block` and never post a fold or wrap.

| Job | Per range of 10 | Posted when |
|---|---|---|
| `/v1/block` (block proof) | 1 to 10 | A card is free and blocks of the range wait |
| `/v1/fold` | block proofs - 1 (9 when every block proves alone) | Two adjacent block proofs of the stable prefix exist |
| `/v1/wrap` | 1 | After the root fold, or after the one block proof |
| `/v1/verify` | block proofs + folds + 1 | After each fresh block proof, fold or wrap |

## A range job streams blocks and returns one range proof

The range job moves the range's schedule onto the server: the client opens a range, sends each block's witness as it arrives, and long-polls one status. The server proves the pending blocks together (below), folds the block proofs as soon as two adjacent results exist, wraps the root, and verifies every block proof and fold on CPU threads off the critical path. The client sends one block per PUT whatever the server batches; the batching is entirely server side. Single-proof endpoints are unchanged, and a range job reuses their job ids, so a block proof or fold made either way is made once.

| Method, path | Request | Response | Status codes |
|---|---|---|---|
| `POST /v1/range` | `{chainId, first, size, elfSha256, keysFingerprint, prover}`; `size` 1 to 10000, `keysFingerprint` the prover's from health | `{rangeId, state}`; `rangeId` is the sha256 of the parameters, so opening the same range again returns the same id and resumes it. Opening a `failed` or `dropped` range reopens it: failed jobs and failed checks run again | 202 new or open, 200 done, 400 bad parameter, 409 `keysFingerprint` differs |
| `PUT /v1/range/{id}/block/{n}` | Body: the raw MFBD (`Content-Encoding: zstd` allowed, same caps as `/v1/block`); header `X-Block-Hash: 0x..` (32 bytes) | `{rangeId, block, jobId, state, replaced}` | 202, 200 already proven; 400 bad hash header, body or `n` outside the range; 404; 409 range dropped, or failed and the hash is unchanged; 411; 415 |
| `GET /v1/range/{id}?wait=S&version=V` | Long poll: answers when the status `version` differs from `V`, or after `S` s (cap 30) | Status, below | 200, 400, 404, 503 |
| `GET /v1/range/{id}/result` | none | The wrap job's result (as `GET /v1/jobs/{id}/result`, with `calldata`) plus `rangeId` | 200, 404, 409 not done |
| `GET /v1/range/{id}/block/{n}/proof` | none | The bytes of the block proof that covers block `n` (the same bytes for every block of one batch); sha256 is the block's `proofSha256` | 200, 404, 409 not proven |

| Status field | Meaning |
|---|---|
| `state` | `open` (blocks or folds pending), `wrapping` (root folded, wrap or checks pending), `done` (wrap done and every block proof and fold verified), `failed` (`error` says why), `dropped` (client silent past the TTL) |
| `blocks[]` | Per block: `block`, `hash`, `state` (`missing` until PUT), `proofFirst`, `proofLast`, `proofBlocks` (first and last block and K of the block proof that covers it; the job fields below are that proof's), `jobId`, `publics` (the proof's), `putAtMs`, `gpu`, `tool`, `real`, `prover`, `resident`, `steps`, `proveMs`, `proofBytes`, `proofSha256`, `stageMs`, `startedAt`, `endedAt`, `endedAtMs`, `verify` (`pending`, `ok`, `failed`), `verifyMs`, `verifyError`, `serverUploadMs`, `uploadBytes` |
| `proofs[]` | Per block proof, in block order: `first`, `last`, `blocks` (K), `proofFirst`, `proofLast`, `proofBlocks`, `publics` and the job fields above; one entry per proof, so GPU time sums here without repeats |
| `folds[]` | Per fold in plan order, over the block proofs as they stand (blocks not yet proved count as one proof each, so the list changes while blocks wait): `index`, `anchor`, `terminal`, `left`, `right` (range names `a-b`), `level`, `state` (`waiting` until both inputs are done) and the job fields above |
| `batching` | `mode` (`adaptive` or `fixed`), `maxBlocksPerProof`, `stepBudget` |
| `wrap` | The wrap job's fields, or `{state: waiting}` |
| `progress` | `blocksPut`, `blocksDone`, `proofsDone`, `foldsDone`, `foldsTotal`, `verified`, `verifyPending`, `verifyTotal` |
| Timing | `createdAt`, `firstPutAtMs`, `resultAtMs`, `wallMs` (first PUT to result ready, server clock), `serverNowMs`, `lastClientAgoMs`, `clientTtlS` |
| `version` | 16 hex of the status hash; pass it back as `version` to long-poll |

| Rule | Behaviour |
|---|---|
| Fold order | Binary counter over the block proofs (`range_plan.hpp`): a fold is made when two adjacent results of the same level exist; at the end the leftovers fold left to right. Ten one-block proofs: `0-1, 2-3, 0-3, 4-5, 6-7, 4-7, 0-7, 8-9, 0-9` (offsets). Proofs `[0]`, `[1-9]`: `0-9`. One proof of 10: no fold. A fold only runs over proofs that cannot change shape (their jobs are running or done, with no queued block before them), and the closing folds wait until every block of the range is in a proof. `a` is always the earlier range, whatever order the block proofs finish in. A fold needs only `a.terminal == b.anchor` (public values), so proofs of any K fold |
| Batching | When a card is taken for a queued block of a range, the server joins the queued block jobs of that range around it into one block proof (see the batching table below); other ranges' blocks and running or done blocks are never joined |
| Scheduling | A ready fold or wrap runs before the next block proof. With two cards, block proofs run in parallel and folds go to whichever card is free. A pre-execute thread runs the block executor for queued range blocks while the GPU proves, and steps aside while a worker, ZisK or Airbender, waits to execute its own block |
| Checks | Each done block proof's publics must describe its blocks (anchor the parent of the first, terminal the last) with the last block's `X-Block-Hash`; the driver also checks the publics equal the fold of its own emulator streams. Each block proof and fold is verified on a CPU thread; only a failed check stops the range (`verify of ... failed`) |
| Reorg | A PUT with a new hash for block `n` replaces its block proof (a batch is dropped and its other blocks are proved again), clears every fold over `n` and the wrap, and cancels those jobs if still queued. A done fold of the old chain stays on disk, so returning to the old hash reuses it. A new hash also revives a failed range |
| Restart | Ranges (with their batches and fold jobs) are saved under `<jobs-dir>/ranges/<id>/range.json`; finished block proofs survive, and jobs stopped by the restart run again |
| TTL | Any range request from the client resets its clock; past `--range-client-ttl-s` an unfinished range is `dropped` and its queued jobs cancelled |
| Retention | Finished ranges beyond `--range-retain` or `--range-retain-gb` are deleted with the jobs they created (shared jobs stay) |

| Invalidate and resume | Call | Effect |
|---|---|---|
| Invalidate a block after a reorg | `PUT /v1/range/{id}/block/{n}` with a new `X-Block-Hash` | Replaces block `n`'s proof, clears every fold over `n` and the wrap, cancels those jobs if still queued; `replaced: true` in the reply |
| Resume after a client restart or failure | `POST /v1/range` with the same parameters | Same `rangeId`; an open range continues, a `failed` or `dropped` range reopens and runs its failed jobs and checks again |
| Resume after a server restart | Reopen as above | Ranges and finished block proofs are read from `<jobs-dir>/ranges/<id>/range.json`; jobs the restart stopped run again |
| Abandon | Stop sending | After `--range-client-ttl-s` the range is `dropped` and its queued jobs are cancelled; there is no delete endpoint |

| Client (`z6m_rollup --range-job`) | Behaviour |
|---|---|
| Needs | `--backend zisk --prover-url URL`; not with `--stop-after block` |
| Feeder | Fetches witnesses in block order and PUTs each one with its header hash |
| Executor | Runs the local emulator per block for the expected publics |
| Status loop | Long-polls; emits a `block` event (one per block proof) and a `fold` event per fold, with `rangeId`, `gpu`, `proveMs`, `remoteStageMs`, `gpuLockMs`; `skipped` for results that ended before this run |
| Lazy fetch | A fetcher thread downloads each block proof into the local proof store, checks `proofSha256` and inspects it locally (`proof_fetch` event with `downloadMs`, `inspectMs`, `localInspect`) |
| Result | Folds the expected range publics with the C++ fold rule and refuses a range proof whose publics, keys or `isAggregate` differ, before any calldata is written. A tracked chain whose last block hash changed stops the run with `reorg_detected`; the rerun PUTs the new hash |
| Events | `range` `open`, then `done` with `serverWallMs`, `clientWallMs`, `gpuMs`, `gpuLockMs`, `gpus`, or `failed` / `interrupted` |
| Store | `ranges/<a-b>/range_job.json` holds the `rangeId`; `tree.json` has `order: binary-counter` |

## Several pending blocks of a range prove as one block proof

| Item | Rule |
|---|---|
| When | A worker has a card and picks a queued block job that a range created. Block jobs sent through `/v1/block` are never joined |
| Which blocks | The queued block jobs of the same range at consecutive block numbers around the picked block, from the lowest of that run upwards, at most `--max-blocks-per-proof` of them (default 10, at most the guest cap 64), at most `--range-batch-steps` summed pre-executed steps when that is set, never past the range's last block and never into another range |
| Step budget | Steps come from the pre-execute thread. With a budget the first block is always taken and the next block only if its steps are known and the sum stays within the budget |
| A single block | When no neighbour is queued the block runs as a K = 1 job, the same job as the single-block API |
| Input | The members' MFBD bodies framed as a K-bundle envelope (`frame_mfbd_chain`, the layout of `mfbd_chain`); publics from the members' pre-executed streams folded when all are present, else one executor run on the framed input; the guest links the blocks and the backend compares its publics with that stream |
| Members | Their jobs become `merged` and never run; the batch job lists them in `members` |
| Policy `adaptive` (default) | The rule above, applied whenever a card frees up |
| Policy `fixed` | A range's block jobs are not picked until every block of the range has been sent; then the range is proved in blocks of at most `--max-blocks-per-proof` (one proof of 10 with the default cap). Use it to compare latency against `adaptive` |
| Policy `adaptive` minimum | `--range-batch-min N` (default 1, plain adaptive): a block job is not picked until N consecutive blocks of its range are queued, or the range's remaining blocks (not yet proved) are fewer than N and all queued. N is capped at `--max-blocks-per-proof`; `fixed` ignores it. Reason: the fixed cost of about 6 s per proof makes K of 1 to 4 keep a card busy; N = 5 gives about two proofs per 10-block range, but 9+1 when behind. `rollup/ops` runs N = 10: one proof per range, about 6.5 s less card time per range, the proof starts once the range's last block is queued |
| Cap 1 | `--max-blocks-per-proof 1` is one block per proof, as before batching |
| Idempotence | A batch's job id hashes its members' job ids, so the same blocks batched again are the same job and a done one is reused |

## The client trusts the server for proving, and checks what it can

| Property | Checked by the client | Trusted to the server |
|---|---|---|
| Keys and ELF | Health keys and `guestElfSha256` equal the local ones | That the server proves with them |
| Result metadata | Kind, keys, publics against the local emulator stream and the C++ fold rule | |
| Proof bytes | sha256 against `proofSha256`; byte equality on every verify | |
| Proof content | With local inspect: kind, keys and publics read from the proof file itself | Without local inspect: that the file matches its metadata |
| Proof validity | | `cargo-zisk verify` runs on the server (verify jobs); pilfflonk proofs are checked again on chain by the verifier contract |
| Final check | The on-chain `ZiskVerifier` (blake3, through `ZiskVerifierAdapter` and `GnosisRangeVerifier`) | Nothing: a forged or mismatched proof reverts `InvalidProof` (measured on anvil with the box's calldata) |

Local mode runs inspect and verify on the same host as the prover. Remote mode with local inspect checks the same fields from the downloaded bytes; it does not run the STARK verifier locally. Without local inspect, a server that lies about a block proof or fold is caught only by the on-chain pilfflonk verification of the final wrap. The on-chain verifier is the final check in every mode.

## Remote runs add fields to manifests, events and status

| Record | Added fields |
|---|---|
| Proof store manifests (same layout as local mode) | `prover`, `tool`, `real`, `proofBytes`, `proveMs`, `gpu`, `hardwareId`, plus `remoteJob` (64 hex, checked on load), `remoteStageMs`, `localInspect`, and `timing` (the stage timers of the driver doc, ms and bytes) |
| Driver job events | `prover`, `tool`, `real`, `proofBytes`, `proveMs`, `gpu`, `hardwareId` (the server's), plus `remoteJob`, `remoteStageMs`, `localInspect`, `resident` |
| Driver `block` and `proof_fetch` events of a range job | One event per block proof: `block` (the last block, as before), `firstBlock`, `lastBlock`, `blocks` (K), `blockSteps` (K > 1, per block from the local run), `gasUsed`, `txCount`, `inputBytes` summed over the blocks, `steps` and `proveMs` the proof's |
| `z6m_rollup stage-report` | Counts block proofs and the blocks they cover, and prints GPU prove seconds per proof and per block |
| `ranges/<a-b>/tree.json` | `blockProofs` (anchor, terminal, K of every block proof) next to `folds` |
| `<store>/hardware.json` | The server's `hardware`, plus `proverUrl` and the local probe under `local` |
| Live loop `status.json` | `proverUrl` |
| Live loop events | Block proof: `remoteStageMs` summed per key over the blocks, `remoteJobs` listing every block proof's job (one entry per proof) when the range has more than one proof; block proof stage `done`: `blocks`, `proofs`, `proofSpans`; block `proven`: `proofFirst`, `proofLast`, `proofBlocks`, `proofProveMs` for a block inside a multi-block proof, with `proveMs` the block's equal share |
| Live loop watchdog | Adds 300 s (`REMOTE_MARGIN_S`) to the ZisK timeout per remote job; fold and wrap count two jobs (the job and its verify) |
| Proving tab of the dashboard and the gno-proofs tracker | Per range the prover, remote job id, GPU index and remote stage times; hardware line "remote prover via URL"; REAL only when the event's `real` is `true` (the backend sets it only for a known real tool string) |

| Event and manifest field | Meaning |
|---|---|
| `prover` | `zisk` or `airbender` |
| `tool` | `mock`, `fake`, or the real tool version, for example `cargo-zisk 1.4.0-alpha` |
| `real` | `true` only for a known real tool |
| `proofBytes` | Size of the stage's proof file (block proof and fold STARK file, wrap SNARK file) |
| `proveMs` | Wall time of the external proving commands |
| `gpu` | GPU index that ran the job |
| `hardwareId` | `host:<hostname>/gpu:<model>x<count>/cuda:<ver>` of the proving host |

## Airbender block proofs come from one resident prover per card

`--prover airbender` serves `POST /v1/block` with the raw MFBD witness and nothing else. Each held card runs one `z6m_prover_airbender prove-dir` (setup about 50 s once, then about 4 s per block). The server stages the witness as `flatWitnessBundle<N>.mfbd`, waits for the block's line in `events.jsonl`, and stores `proof.bin` as the job's proof.

| Flag | Default | Meaning |
|---|---|---|
| `--prover airbender` | off | Needs `--gpu-pool` (or `airbender:GPUS`). May run beside `zisk` on the same pool; `--guest-elf`, keys and the ZisK flags are then needed for `zisk` only |
| `--airbender-bin PATH` | required | `z6m_prover_airbender` |
| `--airbender-guest PREFIX` | required | Guest path without `.bin`/`.text`; `elfSha256` of an airbender block proof is the sha256 of `PREFIX.bin` |
| `--airbender-vk FILE` | required | Verification key the prover checks every proof against |
| `--airbender-env NAME=VALUE` | none | Repeatable; added to the resident's environment (`FSV_DIR`, `LD_LIBRARY_PATH`, `RISCV_MERGE_WINDOW`, `RUST_MIN_STACK`). The server sets `CUDA_VISIBLE_DEVICES` and `CUDA_DEVICE_ORDER=PCI_BUS_ID` to the pool's card |
| `--airbender-idle-s`, `--airbender-timeout-s` | 60, 900 | Idle seconds before SIGTERM and the card lock release; wall limit per block |

| Behavior | Detail |
|---|---|
| Block proof job | Still runs `--guest-cmd` for the 256-byte publics; Airbender proves the block, not those publics |
| Result | Manifest adds `blockHash` and `verified` (checked by the prover against the vk); `tool` is `z6m_prover_airbender <binary sha256 prefix>`; the prover's event line is the `airbender.json` sidecar |
| Fold, wrap, verify | Job fails with `airbender produces block proofs only` |
| Range job | `POST /v1/range` with `prover: airbender` returns 400 with the same text |
| Failed block | Job fails with the event's `error` (preflight, prove or verify stage) |
| Health | Lists the prover with `guestElfSha256` (guest sha), `keys.airbenderVkSha256`, `gpuResident` |

## Airbender range proofs are program jobs on the prover's own cards

With `--airbender-range-guest`, `POST /v1/program?prover=airbender&elfSha256=<sha256 of PREFIX.bin>` takes one MFBD envelope of up to `--airbender-range-max-blocks` blocks (or an `EEZ1` batch) and returns one range proof wrapped for L1. Each held card runs one resident `z6m_prover_airbender prove-range-dir`: setup about 20 s once, then about 30 s per 10-block range. The job is the same program job kind as ZisK's, on the same job API, store and GPU pool.

| Flag | Default | Meaning |
|---|---|---|
| `--airbender-range-guest PREFIX` | off | Rollup guest program path without `.bin`/`.text`; turns on Airbender range proofs. The block guest, `--airbender-guest` and `--airbender-vk`, become optional |
| `--airbender-calldata PATH` | none | `airbender_l1_calldata`; without it the result has no proof bytes |
| `--airbender-range-max-blocks N` | 20 | Most blocks in one range, 1 to 64 |
| `--prover airbender:1` | none | With `--gpu-pool`, the cards the prover may lease, within `--gpus`; `--prover zisk:0 --prover airbender:1 --gpus 0,1` keeps each prover on its own card |

| Behavior | Detail |
|---|---|
| Input check | `elfSha256` must equal the range guest's; the body must start with `MFBD` (1 to max blocks) or `EEZ1`; otherwise 400 |
| Card | A range job stops the card's block resident first, and a block job stops the range resident; with `--airbender-shared` one resident serves both |
| Result | `program.json`: `programVk` (the wrap's `auxInput`), `publicInput`, `publicValues` (256 bytes), `publicValuesKeccak`, `proofBytes` (wrap verifier calldata), `blocks`, `cycles`, `proveMs`, `timings` |
| Proof | `GET /v1/jobs/{id}/proof` returns the calldata bytes |
| Stage timers | `queue`, `gpuLock`, `start` (setup, first job only), `execute`, `base`, `recursion`, `compression`, `l1Wrap`, `calldata` |
| Program key | The range commands default `RECURSION_UNROLLED_LAYERS` to 0, so every range wraps to one `auxInput` |
| Health | The prover lists `rangeProofs`, `rangeGuestSha256` and `rangeResidentPids` |

## One shared Airbender resident serves range and block proofs

With `--airbender-shared` (needs `--airbender-guest`, `--airbender-vk` and `--airbender-range-guest`) each held card runs one `z6m_prover_airbender prove-shared-dir`. It loads both guest programs into one prover: one GPU arena, one host trace pool, the recursion programs once. The job API is unchanged; the server decides the order, the resident proves what it is given.

| Flag | Default | Meaning |
|---|---|---|
| `--airbender-shared` | off | One resident per card for both job kinds; switching kinds costs no setup |
| `--airbender-block-newest-first` | off | Among queued block jobs, the highest block runs next |
| `--airbender-block-max-lag N` | 0 (off) | A queued block job more than N blocks below the newest queued one is skipped |
| `--airbender-block-max-age-s N` | 0 (off) | A block job queued longer than N seconds is skipped |
| `--airbender-block-retain N` | 200 (0: all) | Keep the newest N finished Airbender block jobs, skipped ones included; older ones are deleted |

| Behavior | Detail |
|---|---|
| Priority | A ready range job always runs before any block job; block jobs fill the gaps |
| Range latency | At most one running block proof ahead of it: about 5 s (preflight, prove, verify), bounded by `--airbender-timeout-s` |
| Skipped | Applies to `--prover airbender` block jobs; the job fails with an error starting `skipped:` |
| Program keys | Range proofs keep `RECURSION_UNROLLED_LAYERS` (default 0) and wrap for L1; block proofs keep the automatic unrolled depth and stop at `RecursionUnified` |
| Result | `result.json` of an Airbender block job adds `airbenderEvent`, the prover's event line |
| Health | The prover adds `sharedResident` and `blockPolicy` (`newestFirst`, `maxLagBlocks`, `maxAgeS`) |
| Build | `prove-shared-dir` needs the pipeline patched by `cargo_44g.sh`; a plain build refuses to start it |

## The server takes the backend's flags

```
z6m_prove_server --jobs-dir DIR [--listen 127.0.0.1:8080] [--prover NAME]... [--max-body-mib 512] [--zisk-version V]
  [--gpu-pool LOCK_DIR [--gpus 0,1] [--gpu-free-mib 2000] [--gpu-mem-cmd 'CMD {gpu}'] [--gpu-pool-poll-ms 3000]]
  [--gpu-stats-cmd 'CMD ARG']
  [--range-retain 64] [--range-retain-gb 50] [--program-retain 32] [--orphan-age-s 3600] [--disk-path DIR] [--range-client-ttl-s 1800] [--range-verify-threads 2]
  [--max-blocks-per-proof 10] [--range-batching adaptive|fixed] [--range-batch-steps 0] [--range-batch-min 1]
  [--stage-guest-elf auto|on|off] [--zisk-resident PATH] [--zisk-resident-idle-s N]
  --guest-cmd PATH [--guest-arg ARG]... [--allow-fake-guest] [--guest-timeout SECONDS]
  --zisk-cli PATH --zisk-dev-cli PATH --zisk-host PATH --guest-elf PATH [--aggregation-toml PATH]
  (--keys-json FILE | --program-vk HEX --root-c HEX --recurser-vk HEX)
  [--proving-key DIR] [--proving-key-snark DIR] [--gpu] [--zisk-timeout-s N]
```

| Flag | Default | Meaning |
|---|---|---|
| `--jobs-dir` | required | Job store, survives restarts |
| `--listen` | `127.0.0.1:8080` | Loopback only |
| `--prover NAME` | `zisk` | Repeatable; selects a backend, each with its own backend config and keys fingerprint. `airbender` serves block proofs and, with `--airbender-range-guest`, range proofs as program jobs. `NAME:GPUS` picks the prover's cards; with `--gpu-pool` they must be within `--gpus` |
| `--gpu-pool DIR` | off | Absolute lock directory, created if missing; turns on `--gpu`. See GPU scheduling |
| `--gpus LIST` | env `GPU_ORDER`, else `0,1` with a pool | Pool cards in preference order; without a pool, needs `--gpu` |
| `--gpu-free-mib`, `--gpu-mem-cmd`, `--gpu-pool-poll-ms` | 2000, `nvidia-smi ... -i {gpu}`, 3000 | Pool only: free below this many MiB in use, the command that prints them (`{gpu}` replaced, first number read; a failed check counts as busy), retry interval |
| `--range-retain`, `--range-retain-gb` | 64, 50 | Finished range jobs kept, newest first; the newest is always kept. Older ones are deleted with the jobs they created. The GB cap counts the whole job store: ranges, standalone program, block and failed jobs together, newest kept |
| `--program-retain N` | 32 | Finished program jobs (Airbender range proofs, about 30 MB each) kept, newest first |
| `--orphan-age-s N` | 3600 (0: keep) | A failed job outside every range (failed, stale keys, unreadable `meta.json`) is deleted this long after it ended; queued and running jobs never are |
| `--disk-path DIR` | the jobs dir's parent | Directory whose filesystem `/v1/health` reports as `usageFs` |
| `--gpu-stats-cmd 'CMD ARG'` | `nvidia-smi --query-gpu=index,utilization.gpu,memory.used,temperature.gpu,power.draw --format=csv,noheader,nounits` | Run every 10 s by a background thread while any prover has cards; rows `index, util, MiB, C, W` fill health `gpus[]` `utilizationPct`, `memUsedMiB`, `temperatureC`, `powerW`. Null when the command is missing or fails, or a field is not a number |
| `--range-client-ttl-s` | 1800 | An unfinished range job whose client sent nothing for this long is dropped; its queued jobs are cancelled |
| `--range-verify-threads` | 2 | CPU threads that verify a range job's block proofs and folds |
| `--max-blocks-per-proof` | 10 | Most blocks in one block proof, for `/v1/block?first=` and for range batches; 1 to 64 (the guest's `kRollupMaxBlocks`). K = 64 measured at 132 s on one card (`MB/logs/S2/CURVE.md`) |
| `--range-batching` | `adaptive` | `adaptive` or `fixed`, see the batching table |
| `--range-batch-steps` | 0 | Step budget of a batch from pre-executed steps; 0 is none |
| `--range-batch-min` | 1 | Adaptive only: consecutive queued blocks needed before a batch starts, or the whole remaining tail; 1 to 64. Shown as `batching.minBlocks` in the range status and `rangeJobs.batchMin` in health |
| `--stage-guest-elf` | `auto` | `cargo-zisk aggregate` and the resident prover read the TOML's allow-listed ELF from `<cargo target dir>/elf/riscv64ima-zisk-zkvm-elf/release/<program>` of `<TOML dir>/../Cargo.toml` (`cargo metadata`, so `CARGO_TARGET_DIR` counts). At start the server copies `--guest-elf` there when the file is absent, keeps an equal file, and refuses to start (exit 2) when a different file is there or the path cannot be resolved. `auto` does this with a real ZisK tool only, `on` always, `off` never. Health `allowListElf`: `{program, path, sha256, staged}` or null |
| `--max-body-mib` | 512 | Request body cap, 1 to 4096 |
| `--zisk-version` | `keys.json` `zisk`, else env `ZISK_VERSION`, else the compiled default `1.4.0-alpha` | Expected ZisK version. A `--version` line must carry it as one exact token (a leading `v` ignored), and 1.3.x is refused. An env `ZISK_VERSION` that differs from `keys.json` is ignored with a warning on stderr |
| `--zisk-resident`, `--zisk-resident-idle-s` | off, 30 | Resident ZisK prover: path of `z6m_prover_zisk`; idle seconds before its stdin is closed and the GPU freed |
| `--guest-cmd`, `--guest-arg` | required, none | Block executor (`rollup/guest/z6m_zisk_guest.sh`), as the driver's |
| `--allow-fake-guest` | off | Fake block executor, proves nothing; tests only |
| `--guest-timeout` | 600 s | Block executor limit |
| `--zisk-cli`, `--zisk-dev-cli`, `--zisk-host`, `--guest-elf`, `--aggregation-toml` | `--guest-elf` required | As the driver's zisk backend |
| `--keys-json` or `--program-vk`, `--root-c`, `--recurser-vk` | required | Real keys |
| `--proving-key`, `--proving-key-snark`, `--gpu`, `--zisk-timeout-s` | as the driver | As the driver's zisk backend; timeout 3600 s per command. `--gpu` alone (no pool, no `--gpus`) runs zisk on card 0 |

| Exit | Meaning |
|---|---|
| 128 + signal | Stopped by SIGINT (130), SIGTERM (143) or SIGHUP (129) |
| 1 | Runtime error |
| 2 | Usage or configuration |

## The job store is bounded by count, age and bytes

| Job kind | Rule | Flag (default) |
|---|---|---|
| Range jobs and the jobs they created | Newest finished ranges | `--range-retain` (64) |
| Program jobs (Airbender range proofs) | Newest finished | `--program-retain` (32) |
| Airbender block jobs, done or `skipped: ...` | Newest finished | `--airbender-block-retain` (200) |
| Failed, stale-key or unreadable jobs outside a range | Age since they ended | `--orphan-age-s` (3600) |
| Every kind together | Newest kept until the store holds this many bytes | `--range-retain-gb` (50) |

Housekeeping runs every second. `GET /v1/health` reports `disk`: `jobStoreBytes` (rescanned every 60 s), `jobsFs` (total, used and free bytes of the filesystem holding the store) and `usageFs` (the same for `--disk-path`).

# apidemo: a fictional Wharf installation

Three hosts, six stacks, their containers, events, deployments and logs, in the exact shape of the
JSON API (`docs/openapi.yaml`). Nothing in it is real. The API's tests hold it to the contract
(`api_conformance_test.go`), so a demo cannot show what the controller would never send.

| File | What it is |
|---|---|
| `fixtures/*.json` | The source. Times are "how long ago", so the data never ages. |
| `apidemo.go`, `respond.go` | `Load(now)` builds the dataset; `Respond(method, url)` answers a read like the controller. |
| `snapshot.json` | The dataset at one instant (`reference`), everything computed. For consumers that are not Go. |
| `golden.json` | What `Respond` says for a list of requests, at that instant. For those consumers to check themselves against. |

## Using the snapshot from another language

1. Move every time forward by `now - reference`: a host's `last_seen_at`, a deployment's `created_at`,
   an event's `time` and `time_nano` (nanoseconds, an `int64`: keep it exact), a container's `created`
   (`2006-01-02 15:04:05 -0700 MST`), and the first word of each log line (RFC 3339 with nanoseconds).
   Ages then stay what they were, so `Up 5 hours` stays true.
2. Answer the reads from it, with the filters, limits and errors of `Respond` (`respond.go` is short).
3. Check yourself: at `reference`, every case of `golden.json` must come out identical.

`TestMovingTheSnapshotEqualsLoadingLater` proves step 1 against loading the fixtures at the new date.

## Changing the data

Edit `fixtures/`, then regenerate both files:

    go test ./internal/apidemo -run 'TestSnapshotIsUpToDate|TestGolden' -update

The tests fail while either file is stale. A consumer (a gateway extension, an app's demo mode) copies the
two files again and runs its own tests against `golden.json`.

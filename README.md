# Tapgate Broker

A standalone, offline prototype for approving one fast-forward update to an
existing Git branch. Milestone 2 exercises real Git objects and ref updates in
disposable bare repositories. Approval remains simulated. The prototype
provides **no real push protection**.

## How a push works

Approval covers one change from the reviewed commit to the proposed commit.
Git checks the branch tip again as it writes the ref.

```mermaid
flowchart TD
    Client["Client supplies a Git pack and a push request"] --> Snapshot
    Snapshot["Broker imports the pack into a bare snapshot"] --> Check
    Check{"Allowed branch and valid fast-forward<br/>from the current destination tip?"}
    Check -->|No| Stop["Stop without updating the branch"]
    Check -->|Yes| Review["Review the destination, branch, commit IDs and subjects"]
    Review --> Approval{"Simulated consent and key assertion<br/>valid for this exact change?"}
    Approval -->|No| Stop
    Approval -->|Yes| Consume["Recheck policy and expiry, then consume the approval"]
    Consume --> Write["Git conditionally updates the destination ref"]
    Write -->|Tip matched| Done["executed<br/>Branch advanced"]
    Write -->|Tip changed| Stale["stale<br/>Requires fresh review"]
    Write -->|Response lost| Unknown["unknown<br/>Read the ref before any new request"]
```

## Run locally

Use Python 3.11 or newer. The Git demo and integration tests also require
Git at `/usr/bin/git` (tested with Apple Git 2.39.5).

```sh
PYTHONPATH=src python3 -m tapgate_broker.cli git-demo
```

This creates temporary client, snapshot and destination repositories, imports
a proposed commit, and checks the final destination ID against the reviewed
ID. All three repositories are removed on exit. No network or credentials
are needed.

For the original in-memory demo, run the following command.

```sh
PYTHONPATH=src python3 -m tapgate_broker.cli demo
```

The demo uses a fixed clock, a tiny commit graph and simulated consent with
an ephemeral HMAC key. Expect a review of `demo-origin` / `refs/heads/main`,
then `approved -> executed` and a final tip of 40 c characters. Random
request IDs, nonces and assertions stay out of the demo output.

Run the tests with pytest. On a fresh checkout, create a virtual environment
and install pytest first. Installation needs cached packages or network access.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'pytest>=8'
.venv/bin/python -m pytest -q
```

## Contract

`Broker.submit` accepts the JSON request in [CONTEXT.md](CONTEXT.md) and a
requester identity supplied separately by the trusted caller. Policy selects
one repository, remote identifier and simple branch name. The broker checks
the snapshot, freezes the action for 60 seconds, requests consent and verifies
an assertion bound to that action. Concurrent submissions return `busy`.

The broker consumes the nonce before attempting a conditional ref update.
A changed tip returns `stale` and requires fresh review. A lost response
returns `unknown` and blocks submissions until `Broker.reconcile()` reads
the ref. That observation cannot establish who wrote it. No automatic retry
occurs. In-memory events contain only request IDs and statuses.

## Local Git boundary

The demo fixture prepares the client pack before handing it to the broker.
The broker accepts self-contained pack bytes separately from the unchanged
JSON request. Only trusted setup code supplies storage paths and the bare
destination. Git runs with an explicit environment, disabled hooks and
protocols, and no inherited user or system configuration.

1. Check pack size (8 MiB maximum), object count (1–4096) and checksum.
   Run `git index-pack --strict` in a fresh bare snapshot.
2. Read the exact destination ref. Require both IDs to be commits in the
   snapshot and the old commit to be an ancestor of the proposed one.
   Derive the review from the pinned commit range.
3. After approval, repack only the history reachable from the approved ID.
   Import it into the destination and run `git update-ref --no-deref` with
   both IDs. A competing update can leave unreachable objects behind, but
   the conditional write preserves the competing ref.

This models the receiving side locally. It does not exercise a network push
or server-side hooks. The destination and its configuration must be trusted.
The pack limits cover compressed input and object count. They do not bound
expanded object sizes or provide process isolation. Use only disposable test
data. Keep the snapshot and broker alive through any reconciliation.

Both demos simulate consent, key verification, identity and time. Durable
state, authenticated IPC, hardware approval, trusted display and a dedicated
OS identity remain future work.

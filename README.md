# Tapgate Broker

A standalone, offline prototype for approving one fast-forward update to an
existing Git branch. Milestone 2 exercises real Git objects and ref updates in
disposable bare repositories. Approval is a verified FIDO2 assertion; the
demos and tests use a software key, and one command uses a real key against a
throwaway repository. The prototype provides **no real push protection**.

## How a push works

[Explore the interactive push diagram](https://dengel.github.io/tapgate-broker/)
to see the proposed remote setup and compare five outcomes, including a
branch that moves during review and a lost reply.

Approval covers one change from the reviewed commit to the proposed commit.
Git checks the branch tip again as it writes the ref.

```mermaid
flowchart TD
    Client["Client supplies a Git pack and a push request"] --> Snapshot
    Snapshot["Broker imports the pack into a bare snapshot"] --> Check
    Check{"Allowed branch and valid fast-forward<br/>from the current destination tip?"}
    Check -->|No| Stop["Stop without updating the branch"]
    Check -->|Yes| Review["Review the destination, branch, commit IDs and subjects"]
    Review --> Approval{"Consent and FIDO2 assertion<br/>valid for this exact change?"}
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

Install the pinned runtime dependencies and pytest into a virtual
environment. Installation needs cached packages or network access.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python -m pip install 'pytest>=8'
```

```sh
PYTHONPATH=src .venv/bin/python -m tapgate_broker.cli git-demo
```

This creates temporary client, snapshot and destination repositories, imports
a proposed commit, and checks the final destination ID against the reviewed
ID. All three repositories are removed on exit. No network or credentials
are needed.

For the original in-memory demo, run the following command.

```sh
PYTHONPATH=src .venv/bin/python -m tapgate_broker.cli demo
```

The demo uses a fixed clock, a tiny commit graph, automatic consent and a
software key held in memory. Expect a review of `demo-origin` / `refs/heads/main`,
then `approved -> executed` and a final tip of 40 c characters. Random
request IDs, nonces and assertions stay out of the demo output.

Run the tests with pytest. They never open a hardware device.

```sh
.venv/bin/python -m pytest -q
```

## Real-key smoke test

Connect exactly one security key and run this yourself in a terminal.

```sh
PYTHONPATH=src .venv/bin/python -m tapgate_broker.cli smoke
```

1. Tap to enroll a temporary credential.
2. Read the review and type `yes`.
3. Tap again to approve. The action expires 60 seconds after the review appears.

Success prints `Result: executed` and a destination tip equal to the proposed
commit. The command creates its own bare repository, takes no paths or
credentials, and discards the repository and credential on exit. The key is
asked for presence only, with no PIN or user verification.

## Keys and credentials

The approval key signs the action's challenge under the RP ID
`tapgate-broker.invalid`. It cannot push by itself. This prototype writes to a
local repository and holds no Git credential. Approval code does not run Git,
and Git code does not see assertions. A networked broker would need its own
narrowly scoped push credential, stored separately from the approval key.

The broker checks the credential ID, RP ID hash, user-presence flag, ES256
signature over the authenticator data and challenge, and a strictly increasing
signature counter. Keys that always report a zero counter are unsupported.
Enrollment rejects backup-eligible credentials and does not verify
attestation. The terminal review is an untrusted display, and a tap shows
nothing about what is being signed.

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

Both demos simulate consent, the key, identity and time. Persistent
enrollment, single-use state that survives a restart, authenticated IPC, a
trusted display, a dedicated OS identity and a controlled pilot remain future
work.

# Tapgate Broker

A standalone, offline prototype for approving one fast-forward update to an
existing Git branch. Milestone 1 exercises the authorization flow in memory.
It provides **no real push protection**.

## Run locally

Use Python 3.11 or newer. The demo uses only the standard library.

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

The CLI exposes only the simulation. State disappears on exit. Real Git,
authenticated IPC, durable audit and replay protection, hardware verification,
trusted display and OS isolation remain future work. No Tapgate installation,
credentials, remote or background service is needed.

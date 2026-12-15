# Tapgate Broker — project handoff

## Start here

Build a standalone service that lets a coding agent request a Git push and lets a human authorize that specific change with a hardware key. The broker owns the push credential and performs the operation. The agent receives only a result.

This is a new project. Keep its source, tests, releases and Git history separate from Tapgate. The working name is `tapgate-broker`. The proposed GitHub repository is `dengel/tapgate-broker`. Neither repository creation nor publication is implied by this handoff. Check the current directory and Git state first. Keep development local until the owner requests publication and specifies visibility.

**First session prompt**

> Read CONTEXT.md. Work in this folder only. Initialize a local Git repository on main if this folder has no repository and is outside any other worktree. Implement milestone 1 with tests and a short README. Run the tests and demo, then report what works and what is still simulated. Leave GitHub, real credentials, hardware, system services, and the existing Tapgate installation untouched.

## Why a separate project

[Tapgate](https://github.com/dengel/tapgate) is a macOS Python 3.11+ Claude Code PreToolUse hook. It inspects Bash text for potential pushes, shows a dialog, verifies a FIDO2 tap and returns a permission decision. It is useful for supervised work. Its own README describes two limitations that motivate this project.

- The agent can run under the same account that owns the hook, settings and credential store.
- Recognizing every way to push from arbitrary shell text is impractical. The policy and heredoc scanner already account for about 41% of the reviewed Python implementation.

Move authorization to the operation itself. The first client can be a small CLI. Claude Code, Codex and other agents should eventually use the same request protocol. Tapgate can continue as a separate advisory hook. A hook that approves Bash commands cannot provide this broker's isolation.

## Security goal and limits

For a configured repository and destination, an agent should be able to prepare commits locally but unable to update the protected remote ref without an approved broker operation. This depends on **exclusive write authority**. A separate process running as the agent's user is insufficient. Before claiming enforcement, verify that the agent has no other write path, including existing SSH agent identities, credential helpers, CLI tokens and forge APIs.

The eventual service runs under a dedicated OS identity. Protect its executable, configuration, repository store, enrolled public keys, state, audit log and narrowly scoped Git credentials from agent writes. Keep hardware enrollment and policy changes out of the agent API. The human needs a trusted way to see what the broker is about to do. A presence-only key signs a challenge and cannot display the Git change. A desktop dialog controlled by the agent's account is a remaining trust assumption. Resolve the trusted display and hardware access design before claiming protection from a compromised desktop.

Assume an untrusted client, mutable workspace, concurrent requests and network failures. Host administrator compromise, forge compromise and a human knowingly approving a harmful change are outside the initial scope. No unattended auto-approval, reusable approval tokens, arbitrary shell execution or release of credentials.

## One operation to start with

Support a single fast-forward update to an existing allowlisted branch on one configured remote. Defer branch creation, deletion, tags, force pushes, multiple refs and general command execution. Start with Python 3.11+ and pytest for continuity. These are proposed defaults.

Example client request with illustrative SHA-1 object IDs

```json
{
  "version": 1,
  "operation": "git.push",
  "repository": "demo",
  "ref": "refs/heads/main",
  "new_oid": "1111111111111111111111111111111111111111"
}
```

1. Validate a strict schema. Accept only configured identifiers and a full object ID for the repository's object format. Reject unknown fields. The client cannot select a filesystem path, URL, Git flags, environment, credential or approval outcome.
2. Resolve the destination from broker policy. Obtain the current remote object ID independently. Validate that the proposed commit exists in a broker-controlled snapshot and descends from the current tip. Never rely on a mutable branch name after review.
3. Construct a versioned, canonical action containing the operation, repository identity, resolved destination, full ref, old and new object IDs, policy revision, authenticated requester, fresh broker nonce and expiration. Keep credentials out of this structure. Derive both the review and the challenge from the frozen action. Show the destination, ref, old and new commits, and a reviewable change summary derived from those objects. Label commit messages as untrusted.
4. Require explicit human consent followed by a valid assertion for that exact challenge. Deny on cancellation, timeout, failed verification or changed policy. Atomically consume the single-use approval before execution.
5. Update only the approved ref to the approved object ID, conditional on the remote still pointing at the approved old ID. Enforce the condition at the remote update itself. A separate preflight check leaves a race. A stale request requires fresh review.
6. Record approval and execution as distinct events. Return a bounded result with a request ID. If the connection drops after submission, report an unknown outcome and reconcile with the remote before considering a new request. Never retry an uncertain write automatically.

## Milestone 1 — prove the contract offline

Build a small runnable CLI and in-process broker core. Use a fake repository with a tiny commit graph, fake clock, simulated approver and in-memory conditional ref update. Keep simulation confined to the demo and tests. No production path should accept a client-supplied approval. The demo establishes the state machine only. It provides no OS isolation or hardware security.

Suggested modules under `src/tapgate_broker/` are `protocol.py`, `policy.py`, `binding.py`, `broker.py` and `cli.py`. Keep the approver and repository behind small interfaces. Use standard library facilities where practical. Provide a documented test command and a deterministic demo that needs no network or secrets.

Acceptance tests

- A valid approval advances exactly one allowed ref once. The reviewed action and executed action match.
- Invalid requests, unapproved destinations, non-fast-forward changes and unknown objects fail before prompting.
- Denial, expiration, cancellation, timeout and verification failure leave the ref unchanged. Audit errors cannot swallow cancellation or timeout.
- Changing any bound field invalidates approval. Replays and concurrent duplicate submissions cannot execute twice.
- A remote change during review causes a stale result and preserves the intervening update.
- A simulated lost response distinguishes an unknown outcome from a denial. Logs distinguish approval from successful execution and contain no secrets.

## Later milestones

1. **Local Git integration.** Use disposable bare repositories and no network. Design a constrained object import into broker-owned storage. Avoid running privileged Git in the client's checkout or inheriting its configuration, hooks, helpers or environment. Test a real concurrent ref change and verify the final remote object ID.
2. **Hardware approval.** Add enrollment, a trusted review surface, FIDO2 verification, durable single-use state and restart tests. Test with a software authenticator first. Keep the Git credential separate from the approval key.
3. **OS isolation.** Prototype a macOS service under a distinct identity with authenticated local IPC, protected configuration and administrative enrollment. Validate which identity can access HID and present the dialog. Test from the unprivileged agent account.
4. **Controlled pilot.** Use a disposable remote with restricted credentials. Demonstrate that direct writes from the agent fail and one approved broker update succeeds. Add agent adapters only after the CLI works end to end.

## Reference material

The reviewed Tapgate revision is [97237d8](https://github.com/dengel/tapgate/tree/97237d8f428968f8b1cdd71657e6fdf4c02dd0d1). A sibling checkout may be available at `../tapgate`. Treat it as read-only reference material. This project should build and test independently. Preserve the original MIT notice if copying substantial code.

- `src/tapgate/binding.py` demonstrates immutable canonical bytes and a fresh nonce. Use a new broker-specific domain tag and action schema.
- `src/tapgate/fido.py`, `tests/softkey.py` and `tests/test_wire.py` cover assertion verification and software-device tests. Reconsider counter policy for the supported keys. Avoid broad exception suppression in audit logging. The prior review reproduced a timeout and termination being swallowed after a verified tap.
- `src/tapgate/gate.py` and `prompt.py` illustrate serialized review and explicit denial. Rework the display around a Git ref change.
- Leave the Bash scanner, hook JSON decisions and launcher in Tapgate. The broker should never parse a shell command to decide what operation to perform.

The original review passed 868 tests using simulated hardware. It did not validate physical keys, live Claude Code behavior or any broker implementation.

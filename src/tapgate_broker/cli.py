import argparse


def main():
    parser = argparse.ArgumentParser(prog="tapgate-broker")
    parser.add_argument("command", choices=["demo"])
    parser.parse_args()
    from .broker import Broker
    from .demo import Clock, MemoryRepo, POLICY, REQUEST, SimulatedApprover

    print("Offline simulation. No Git writes or hardware approval.")
    repo, approver = MemoryRepo(), SimulatedApprover()
    broker = Broker(POLICY, repo, approver, Clock())
    result = broker.submit(REQUEST, requester="demo-agent")
    for _, review in approver.reviews:
        print(review)
    print("Events:", " -> ".join(event.status for event in broker.events))
    print("Final tip:", repo.tip(POLICY))
    return int(result.status != "executed")


if __name__ == "__main__":
    raise SystemExit(main())

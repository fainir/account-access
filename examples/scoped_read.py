"""Two read-only checks against a fictional loopback account."""

from pathlib import Path
from tempfile import TemporaryDirectory

from account_access.broker import Broker
from account_access.demo import environment


def main():
    principal = "scoped-read-example"
    with TemporaryDirectory(prefix="account-access-example-") as tmp:
        with environment(Path(tmp)) as (provider, broker, _):
            broker.store.new_client(principal)
            broker.grant(principal, "demo-api", ["summary"])
            summary = broker.run(principal, "demo-api", "summary")
            assert summary["status"] == "COMPLETED", summary["status"]
            assert summary["data"] == {
                "balance": "1234.56",
                "currency": "ILS",
                "environment": "controlled-demo",
            }
            print("summary: COMPLETED (fictional balance 1234.56 ILS)")

            reads_before_denial = provider.api_count
            denied = broker.run(principal, "demo-api", "details")
            assert denied["status"] == "DENIED"
            assert denied["reason"] == "standing_permission_missing"
            assert provider.api_count == reads_before_denial
            print("details: DENIED (zero extra provider reads)")

            reopened = Broker(broker.store).run(principal, "demo-api", "summary")
            assert reopened["status"] == "COMPLETED"
            print("summary after reopening the broker: COMPLETED (same grant)")


if __name__ == "__main__":
    main()

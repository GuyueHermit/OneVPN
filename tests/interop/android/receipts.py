"""Pair private probe labels and receiver records. Emit only case names and outcomes."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re
import sys

VALID = {"proxy", "direct"}
FAILURES = {"unexpected", "SocketTimeoutException", "ConnectException", "SocketException",
            "NoRouteToHostException", "PortUnreachableException"}


def observations(probes, log, preflight=False):
    if next(log, "").strip() != "ready":
        raise ValueError("missing receiver startup")
    arrivals = Counter()
    for i, line in enumerate(log):
        if not re.fullmatch(r"(tcp|udp) (direct|proxy) [0-9a-f]{20}", line.strip()):
            raise ValueError(f"unknown receiver record {i + 1}")
        arrivals[tuple(line.split())] += 1
    reserved = None
    if preflight:
        if not arrivals or next(iter(arrivals))[:2] != ("tcp", "direct"):
            raise ValueError("missing independent TCP preflight")
        pre = next(iter(arrivals))
        reserved = pre[2]
        arrivals[pre] -= 1

    seen, ids, result = set(), set(), []
    for number, line in enumerate(probes, 1):
        row = json.loads(line)
        if not isinstance(row, list) or len(row) != 4 or not all(isinstance(x, str) for x in row):
            raise ValueError(f"invalid probe {number}")
        name, marker, tcp, udp = row
        if (not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,40}", name) or name in seen or
                not re.fullmatch(r"[0-9a-f]{20}", marker) or marker in ids or marker == reserved):
            raise ValueError(f"duplicate or invalid probe {number}")
        seen.add(name)
        ids.add(marker)
        routes = []
        for kind, response in (("tcp", tcp), ("udp", udp)):
            if response not in VALID | FAILURES:
                raise ValueError(f"unexpected response class {number} {kind}")
            if response in VALID:
                arrivals[kind, response, marker] -= 1
                routes.append(response)
            else:
                routes.append("none")
        result.append((number, name, tcp, udp, *routes))

    if not result or any(arrivals.values()):
        raise ValueError("app and receiver records disagree")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true", help="expect an initial independent TCP request")
    parser.add_argument("probes", type=Path)
    parser.add_argument("receiver", type=Path)
    args = parser.parse_args()
    with args.probes.open(encoding="ascii") as probes, args.receiver.open(encoding="ascii") as log:
        rows = observations(probes, log, args.preflight)
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow(("n", "case", "app_tcp", "app_udp", "receiver_tcp", "receiver_udp"))
    out.writerows(rows)

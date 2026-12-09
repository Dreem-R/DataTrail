"""Walk through the platform API end to end (SCRUM-29) and stop at the first surprise.

    python scripts/platform_demo.py                       # http://127.0.0.1:8000
    python scripts/platform_demo.py --base-url http://localhost:8000

Steps: check /health, create a scan, start it, send a sample finding, read it
back with GET /findings, show that a finding carrying a raw value is rejected
(and not echoed back), then finish the scan. Uses only the standard library,
so CI can run it against the Docker Compose stack. All data is synthetic.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request

SAMPLE_FINDING = {
    "scanner": "db",
    "scanner_version": "0.1.0",
    "element": "AADHAAR",
    "confidence": 0.93,
    "location": {
        "kind": "column",
        "db": "demo_fintech",
        "schema_name": "public",
        "table": "customers",
        "column": "aadhaar_no",
    },
    "evidence": {"sampled_rows": 500, "matches": 212, "validator": "verhoeff"},
}
RAW_VALUE = "2345 6789 0123"  # synthetic, never a real Aadhaar number


class DemoFailed(Exception):
    pass


def call(base: str, method: str, path: str, body=None) -> tuple[int, dict | list]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        base + path, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status, json.loads(res.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"null")


def step(title: str, method: str, path: str, status: int, got: int, shown) -> None:
    print(f"\n== {title}\n{method} {path} -> {got}")
    print(json.dumps(shown, indent=2))
    if got != status:
        raise DemoFailed(f"{method} {path}: expected HTTP {status}, got {got}")


def run(base: str) -> None:
    code, health = call(base, "GET", "/health")
    step("1. The stack is up", "GET", "/health", 200, code, health)

    new_scan = {"project": "fintech-demo", "data_source": "demo_fintech", "scanner": "db"}
    code, scan = call(base, "POST", "/scans", new_scan)
    step("2. Create a scan", "POST", "/scans", 201, code, scan)
    scan_id = scan["id"]

    code, scan = call(base, "PATCH", f"/scans/{scan_id}", {"status": "running"})
    step("3. The scanner starts it", "PATCH", f"/scans/{scan_id}", 200, code, scan)

    finding = {"scan_id": scan_id, **SAMPLE_FINDING}
    code, accepted = call(base, "POST", f"/scans/{scan_id}/findings", [finding])
    step("4. Send a sample finding", "POST", f"/scans/{scan_id}/findings", 201, code, accepted)

    path = f"/findings?scan_id={scan_id}"
    code, page = call(base, "GET", path)
    step("5. Read it back", "GET", path, 200, code, page)
    if page["total"] != 1 or page["items"][0]["location"] != SAMPLE_FINDING["location"]:
        raise DemoFailed("GET /findings did not return the finding that was sent")

    leaky = {**finding, "value": RAW_VALUE}
    code, error = call(base, "POST", f"/scans/{scan_id}/findings", [leaky])
    step(
        "6. A finding with a raw value is rejected",
        "POST",
        f"/scans/{scan_id}/findings",
        422,
        code,
        error,
    )
    if RAW_VALUE in json.dumps(error):
        raise DemoFailed("the error response echoed the raw value")
    code, page = call(base, "GET", path)
    if page["total"] != 1:
        raise DemoFailed("the rejected finding was stored")
    print("Nothing was stored, and the value is not echoed back.")

    code, scan = call(base, "PATCH", f"/scans/{scan_id}", {"status": "done"})
    step("7. The scan finishes", "PATCH", f"/scans/{scan_id}", 200, code, scan)
    if scan["findings"] != 1:
        raise DemoFailed("the finished scan should hold exactly one finding")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    args = parser.parse_args(argv)
    try:
        run(args.base_url.rstrip("/"))
    except (DemoFailed, OSError) as exc:
        print(f"\nDEMO FAILED: {exc}", file=sys.stderr)
        return 1
    print("\nDemo passed: scan created, finding stored and read back, raw value refused.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

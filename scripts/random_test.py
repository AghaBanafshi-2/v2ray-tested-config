import os
import random

from common import fetch_candidates, is_well_formed_config, write_output
from v2ray_check import DEFAULT_TEST_URL, test_config

SAMPLE_SIZE = 30


def main():
    candidates = fetch_candidates()
    if not candidates:
        raise RuntimeError(
            "No config candidates were fetched; check the subscription source."
        )
    valid = [item for item in candidates if is_well_formed_config(item)]
    if not valid:
        raise RuntimeError("No candidates passed structural validation.")
    sample = random.sample(valid, min(SAMPLE_SIZE, len(valid)))
    test_url = os.environ.get("V2RAY_TEST_URL", DEFAULT_TEST_URL)
    reachable = []
    for index, item in enumerate(sample, start=1):
        latency_ms, error = test_config(item, test_url=test_url)
        if latency_ms is None:
            print(f"Test {index}/{len(sample)}: failed ({error})")
            continue
        print(f"Test {index}/{len(sample)}: reachable, {latency_ms:.0f} ms")
        reachable.append(item)

    if not reachable:
        raise RuntimeError("No sampled config passed the Xray tunnel health check.")
    write_output(
        "config30.txt",
        reachable,
        header="# V2Ray tunnel HTTP latency-tested entries.",
    )
    print(
        f"Collected {len(candidates)} unique candidates; "
        f"{len(valid)} passed structural validation; "
        f"tested {len(sample)}; {len(reachable)} reachable."
    )


if __name__ == "__main__":
    main()

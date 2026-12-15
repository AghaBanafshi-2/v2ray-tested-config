import random

from common import fetch_candidates, is_well_formed_config, write_output

SAMPLE_SIZE = 30


def main():
    candidates = fetch_candidates()
    valid = [item for item in candidates if is_well_formed_config(item)]
    sample = random.sample(valid, min(SAMPLE_SIZE, len(valid)))
    write_output("config30.txt", sample)
    print(
        f"Collected {len(candidates)} unique candidates; "
        f"{len(valid)} passed structural validation; "
        f"selected {len(sample)}."
    )


if __name__ == "__main__":
    main()

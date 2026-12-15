import random

from common import fetch_candidates, is_well_formed_config, write_output

SAMPLE_SIZE = 30


def main():
    candidates = fetch_candidates()
    sample = random.sample(candidates, min(SAMPLE_SIZE, len(candidates)))
    valid = [item for item in sample if is_well_formed_config(item)]
    write_output("config30.txt", valid)
    print(
        f"Randomly selected {len(sample)} candidates; "
        f"{len(valid)} passed structural validation."
    )


if __name__ == "__main__":
    main()

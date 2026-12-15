from common import fetch_candidates, is_well_formed_config, write_output


def main():
    candidates = fetch_candidates()
    valid = [item for item in candidates if is_well_formed_config(item)]
    write_output("config.txt", valid)
    print(f"Collected {len(candidates)} unique candidates; {len(valid)} passed structural validation.")


if __name__ == "__main__":
    main()

import json
from pathlib import Path


def load_config(path="config.json"):

    config_path = Path(path)

    with config_path.open(
        "r",
        encoding="utf-8"
    ) as file:

        config = json.load(file)

    return config
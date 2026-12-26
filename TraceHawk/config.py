"""Load and validate TraceHawk settings."""

import json
from pathlib import Path

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config.json"


def _integer(minimum):
    return (
        lambda value: type(value) is int and value >= minimum,
        f"a whole number of at least {minimum}",
    )


def _number(minimum, maximum=None):
    limit = f" and at most {maximum}" if maximum is not None else ""
    return (
        lambda value: type(value) in (int, float)
        and value >= minimum
        and (maximum is None or value <= maximum),
        f"a number of at least {minimum}{limit}",
    )


SCHEMA = {
    "detection": {
        "failed_login_threshold": _integer(1),
        "time_window_minutes": _integer(1),
        "password_spray_min_accounts": _integer(2),
        "post_auth_activity_window_minutes": _integer(1),
        "duplicate_count_tolerance_seconds": _number(0),
        "spray_max_success_ratio": _number(0, 1),
        "slow_guess_threshold": _integer(2),
        "slow_guess_window_minutes": _integer(1),
        "distributed_min_ips": _integer(2),
        "distributed_window_minutes": _integer(1),
        "slow_spray_min_accounts": _integer(2),
        "slow_spray_window_minutes": _integer(1),
    },
    "correlation": {
        "time_window_minutes": _integer(1),
        "session_window_minutes": _integer(1),
        "max_ip_chain_minutes": _integer(1),
    },
    "reporting": {
        "output_directory": (
            lambda value: isinstance(value, str) and bool(value.strip()),
            "a non-empty folder path",
        ),
    },
}


def validate_config(config):
    """Reject unknown settings and unusable values. Omitted ones are allowed."""
    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object.")

    for section, settings in config.items():
        if section not in SCHEMA:
            raise ValueError(f"Unknown configuration section: {section}")
        if not isinstance(settings, dict):
            raise ValueError(f"Configuration section {section} must be an object.")

        for name, value in settings.items():
            if name not in SCHEMA[section]:
                raise ValueError(f"Unknown setting: {section}.{name}")
            is_valid, expected = SCHEMA[section][name]
            if not is_valid(value):
                raise ValueError(
                    f"{section}.{name} must be {expected}, got {value!r}."
                )

    return config


def load_config(path=DEFAULT_CONFIG_PATH):

    config_path = Path(path)

    with config_path.open("r", encoding="utf-8-sig") as file:
        try:
            config = json.load(file)
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid JSON in {config_path}: {error}") from error

    return validate_config(config)

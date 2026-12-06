"""AUD-011/012: shared strict telemetry validation helpers."""
import math


def strict_bool(value, name="value"):
    if value is True or value is False:
        return value
    raise ValueError(f"Invalid boolean {name}")


def is_strict_bool(value):
    return value is True or value is False


def finite_number(value, name="value", *, minimum=None, maximum=None, allow_zero=True):
    if type(value) not in (int, float) or isinstance(value, bool):
        raise ValueError(f"Invalid numeric {name}")
    if not math.isfinite(value):
        raise ValueError(f"Non-finite {name}")
    if not allow_zero and value == 0:
        raise ValueError(f"Zero not allowed for {name}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} below minimum")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} above maximum")
    return float(value) if isinstance(value, float) else value


def latency_ms(value):
    return finite_number(value, "latency_ms", minimum=0)


def jitter_ms(value):
    return finite_number(value, "jitter_ms", minimum=0)


def throughput_mbps(value):
    return finite_number(value, "throughput_mbps", minimum=0)


def packet_loss_ratio(value):
    """Packet loss as a ratio in [0, 1]."""
    return finite_number(value, "packet_loss", minimum=0, maximum=1)


def percentage(value, name="percent"):
    return finite_number(value, name, minimum=0, maximum=100)


def rssi_dbm(value):
    """RSSI in dBm; typically negative, reject non-finite and absurd positives."""
    return finite_number(value, "rssi_dbm", minimum=-120, maximum=0)


def airtime_utilization(value):
    return finite_number(value, "airtime_utilization", minimum=0, maximum=1)


def retry_rate(value):
    return finite_number(value, "retry_rate", minimum=0, maximum=1)


def failover_duration_s(value):
    return finite_number(value, "failover_duration_s", minimum=0)

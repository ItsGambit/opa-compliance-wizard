"""5.68.0 (tracker #193): the soak judges memory by the median of the last five samples after a fixed warm-up."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("soak_tool", Path(__file__).resolve().parent.parent / "tools" / "soak.py")
soak = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soak)


def sample(rss):
    return (40, 12, float(rss))


def test_a_short_spike_at_the_end_does_not_decide_the_verdict():
    samples = [sample(100)] * 20 + [sample(180), sample(100), sample(101), sample(100), sample(180)]
    assert soak.median_rss(samples) == 101 and soak.median_rss(samples, count=1) == 180


def test_a_real_step_is_still_seen():
    assert soak.median_rss([sample(100)] * 10 + [sample(130)] * 5) == 130


def test_the_median_of_an_even_count_and_of_fewer_samples_than_asked():
    assert soak.median_rss([sample(100), sample(110)]) == 105
    assert soak.median_rss([sample(100)]) == 100


def test_the_warm_up_is_a_fixed_length_not_a_share_of_the_run():
    assert soak.warmup_seconds(600) == soak.warmup_seconds(1800) == soak.WARMUP_SECONDS
    assert soak.warmup_seconds(60) == 30

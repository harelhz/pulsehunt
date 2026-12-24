"""Probability helpers shared by the detectors."""

import math


def log_binomial_tail(k: int, n: int, p: float) -> float:
    """log P(X >= k) for X ~ Binomial(n, p), stable for tiny probabilities."""
    if k <= 0 or p >= 1.0:
        return 0.0
    if p <= 0.0:
        return -math.inf
    log_p, log_q = math.log(p), math.log1p(-p)
    terms = [
        math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
        + i * log_p + (n - i) * log_q
        for i in range(k, n + 1)
    ]
    peak = max(terms)
    return min(0.0, peak + math.log(math.fsum(math.exp(t - peak) for t in terms)))

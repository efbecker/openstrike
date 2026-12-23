"""Score de 0 a 100, calculado só a partir da evidência dos scanners. A IA nunca participa."""

from collections import Counter
from collections.abc import Iterable

# (desconto por achado, desconto máximo somado) — vários problemas pequenos não pesam como um crítico.
_WEIGHTS = {"critical": (45, 90), "high": (20, 60), "medium": (8, 32), "low": (3, 12), "info": (0, 0)}
# Um único problema grave limita o score, por melhor que seja o resto.
_CEILING = {"critical": 39, "high": 69}


def score(severities: Iterable[str]) -> int:
    counts = Counter(severities)
    total = 100 - sum(min(each * counts[s], cap) for s, (each, cap) in _WEIGHTS.items())
    ceiling = min((limit for s, limit in _CEILING.items() if counts[s]), default=100)
    return max(0, min(total, ceiling))

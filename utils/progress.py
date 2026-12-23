"""tqdm, or a silent stand-in when it is not installed."""

from __future__ import annotations

try:
    from tqdm import tqdm
except ImportError:
    class tqdm:
        def __init__(self, iterable=None, **_options):
            self._iterable = iterable if iterable is not None else ()

        def __iter__(self):
            return iter(self._iterable)

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return None

        def update(self, _n=1):
            return None

        def close(self):
            return None

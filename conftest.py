collect_ignore_glob = []

# Block incompatible langsmith pytest plugin on Python 3.13
import sys

if sys.version_info >= (3, 13):
    try:
        import langsmith.pytest_plugin  # noqa: F401
    except Exception:
        pass

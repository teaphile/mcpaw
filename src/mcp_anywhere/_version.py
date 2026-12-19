"""Single source of truth for the package version.

``pyproject.toml`` reads this file through hatch's dynamic version hook, so a
release only ever has to change one line.
"""

__version__ = "1.0.0"

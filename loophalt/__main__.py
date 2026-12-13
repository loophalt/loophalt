"""Allow `python3 -m loophalt scan ...`."""

import sys

from .cli import main


if __name__ == "__main__":
    sys.exit(main())

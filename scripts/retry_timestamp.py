"""Retry a 'pending' time-stamp on an existing bundle folder:  python scripts/retry_timestamp.py <bundle_dir>"""
import _path  # noqa
import sys
from shield import tsa
print(tsa.stamp(sys.argv[1], "freetsa"))

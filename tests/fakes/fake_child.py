"""Stands in for a command started by secret-run.

--env-json PATH  write the environment it received to PATH
--exit N         exit with status N
"""

import argparse
import json
import os
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--env-json")
parser.add_argument("--exit", type=int, default=0)
args = parser.parse_args()

if args.env_json:
    with open(args.env_json, "w") as f:
        json.dump(dict(os.environ), f)
sys.exit(args.exit)

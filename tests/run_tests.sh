#!/bin/sh
set -e
cd "$(dirname "$0")"
python3 gen_samples.py
python3 compare.py

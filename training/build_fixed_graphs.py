"""Thin runner: python training/build_fixed_graphs.py --help"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from training.graphs.build_fixed_graphs import main

if __name__ == "__main__":
    main()

# Fixture for the code pattern scan (not real code): shell commands and code run from input.
# Uses: os, subprocess, pickle, yaml. Used by: tests/test_code_patterns.py.
import os
import pickle
import subprocess

import yaml


def run(cmd: str) -> None:
    subprocess.call(cmd, shell=True)
    os.system("tar -czf backup.tgz " + cmd)
    subprocess.run(["ls", "-l"])  # fine: no shell


def calc(expr: str):
    return eval(expr)


def load(blob: bytes, text: str):
    yaml.load(text)
    return pickle.loads(blob)


def suppressed(expr: str):
    return eval(expr)  # nosec B307

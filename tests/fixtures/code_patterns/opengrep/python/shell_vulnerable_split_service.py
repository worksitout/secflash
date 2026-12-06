"""Sample for sf-py-shell, second half of a two-file case: nothing here reads a visitor's input.
The host comes from shell_vulnerable_split_controller.py, and the marked line must be caught."""
import os


def ping_host(host):
    os.system("ping -c 1 " + host)  # expect: sf-py-shell

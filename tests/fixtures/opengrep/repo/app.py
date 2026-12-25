import subprocess
import hashlib


def run(cmd):
    return subprocess.call(cmd, shell=True)


def digest(data):
    return hashlib.md5(data).hexdigest()


def run_ignored(cmd):
    return subprocess.call(cmd, shell=True)  # nosemgrep

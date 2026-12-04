"""案例1：直接调用系统命令函数。应检出 PY002。"""
import os


def run(cmd):
    os.system(cmd)  # expect: PY002

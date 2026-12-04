"""案例2：先给 os 模块起别名 o，再通过别名调用。应检出 PY002。"""
import os as o


def run(cmd):
    o.system(cmd)  # expect: PY002

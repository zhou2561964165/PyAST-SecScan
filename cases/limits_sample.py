"""局限样例：用来如实说明 AST 模式匹配做不到的情况。

行末“# expect: 规则编号”表示这一行确实有风险、理想情况下应该检出；
没有标注但被检出的行属于误报。所有危险调用都写在函数里，文件中没有调用这些函数。
"""
import os
import subprocess


def dynamic_lookup(cmd):
    getattr(os, "system")(cmd)  # expect: PY002
    __import__("os").system(cmd)  # expect: PY002


def assigned_name(code):
    run_code = eval
    run_code(code)  # expect: PY001


def shell_from_variable(cmd, use_shell=True):
    subprocess.run(cmd, shell=use_shell)  # expect: PY003


def call_own_function(text):
    def eval(value):  # 自己定义的同名函数，并不危险
        return value.strip()
    return eval(text)

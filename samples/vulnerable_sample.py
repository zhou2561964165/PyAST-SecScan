"""
漏洞示例文件：用于演示和测试 PyAST-SecScan 的四条检测规则。

警告：本文件故意包含危险的代码模式，仅供静态分析使用。
所有危险调用都写在函数内部，并且文件中没有任何地方调用这些函数，
因此即使不小心导入本文件，也不会真正执行危险操作。

每一行应该被检测出来的代码，行尾都带有 "expect: 规则编号" 形式的注释，
自动化测试会读取这些注释来校验检测结果和行号是否准确。
"""
import os
import os as operating_system
import pickle
import pickle as pkl
import subprocess
import subprocess as sp
from os import system as run_command
from pickle import load as deserialize
from pickle import loads as deserialize_bytes
from subprocess import Popen
from subprocess import run as execute


# ---------------- PY001 动态代码执行（eval / exec） ----------------
def calculate(user_input: str):
    result = eval(user_input)  # expect: PY001
    return result


def run_user_code(user_code: str) -> None:
    exec(user_code)  # expect: PY001


def constant_expression():
    # 参数是固定的字符串常量，仍会报告，但严重程度降为 Low
    return eval("1 + 1")  # expect: PY001


# ---------------- PY002 操作系统命令执行（os.system） ----------------
def ping_host(host: str) -> None:
    os.system("ping -n 1 " + host)  # expect: PY002


def show_current_user() -> None:
    os.system("whoami")  # expect: PY002


def module_alias(command: str) -> None:
    operating_system.system(command)  # expect: PY002


def function_alias(command: str) -> None:
    run_command(command)  # expect: PY002


# ---------------- PY003 subprocess 使用 shell=True ----------------
def run_shell(command: str) -> None:
    subprocess.run(command, shell=True)  # expect: PY003
    subprocess.call(command, shell=True)  # expect: PY003
    subprocess.Popen(command, shell=True)  # expect: PY003
    sp.run(command, shell=True)  # expect: PY003
    Popen(command, shell=True)  # expect: PY003
    execute(command, shell=True)  # expect: PY003


# ---------------- PY004 不安全的 pickle 反序列化 ----------------
def load_objects(raw_data: bytes, file_obj):
    data = pickle.loads(raw_data)  # expect: PY004
    obj = pickle.load(file_obj)  # expect: PY004
    alias_data = pkl.loads(raw_data)  # expect: PY004
    alias_obj = deserialize(file_obj)  # expect: PY004
    alias_bytes = deserialize_bytes(raw_data)  # expect: PY004
    return data, obj, alias_data, alias_obj, alias_bytes

"""
安全示例文件：这里的代码不应触发 PyAST-SecScan 已实现的四条规则。

文件中特意放了一些“看起来很像”危险调用的写法，用来说明
基于 AST 的检测与简单的文本匹配有什么不同。
"""
import ast
import json
import pickle
import shlex
import subprocess
from pathlib import Path

# 字符串和注释里出现 eval(x)、os.system("whoami") 只是文本，不是函数调用。
NOTE = "这段文字里写着 eval(x) 和 os.system('dir')，但它只是字符串"


def parse_literal(text: str):
    """ast.literal_eval 只接受字面量，不会执行任意表达式。"""
    return ast.literal_eval(text)


def load_config(text: str) -> dict:
    """使用 JSON 代替 pickle 来读取外部数据。"""
    return json.loads(text)


def save_cache(obj, path: str) -> None:
    """pickle.dumps 是序列化，本身不属于 PY004 反序列化风险。"""
    Path(path).write_bytes(pickle.dumps(obj))


def list_directory(path: str):
    """以列表形式传参并显式关闭 shell。"""
    return subprocess.run(["cmd", "/c", "dir", path], shell=False, capture_output=True, text=True)


def run_tool(args: list[str]):
    """不传 shell 参数时，默认就是 shell=False。"""
    return subprocess.run(args, check=True)


def quote_argument(arg: str) -> str:
    return shlex.quote(arg)


class Model:
    """自定义类中的同名方法不是内置 eval 或 os.system。"""

    def eval(self) -> str:
        return "evaluation mode"

    def system(self) -> str:
        return "model system info"


def use_model() -> None:
    model = Model()
    model.eval()
    model.system()

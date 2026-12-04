"""安全规则测试：四条规则、导入别名识别、严重程度、误报控制。"""
from __future__ import annotations

import ast
import textwrap

import pytest

from pyast_secscan.models.analysis.analyzer import analyze_source
from pyast_secscan.models.entities import Severity
from pyast_secscan.models.analysis.rules import ALL_RULES, get_rule
from pyast_secscan.models.analysis.visitor import collect_import_aliases


def scan(code: str):
    return analyze_source(textwrap.dedent(code), "<test>")


def rule_ids(code: str) -> list[str]:
    return [f.rule_id for f in scan(code)]


# ---------------- 规则元数据 ----------------
def test_four_rules_with_complete_metadata():
    assert [r.rule_id for r in ALL_RULES] == ["PY001", "PY002", "PY003", "PY004"]
    for rule in ALL_RULES:
        assert rule.name and rule.description and rule.risk and rule.recommendation
        assert rule.severity in Severity.ALL
        assert rule.cwe.startswith("CWE-")


def test_get_rule_by_id():
    assert get_rule("PY004").cwe == "CWE-502"
    with pytest.raises(KeyError):
        get_rule("PY999")


# ---------------- 导入别名收集 ----------------
def test_collect_import_aliases():
    tree = ast.parse(textwrap.dedent("""
        import os as operating_system
        from os import system as run_command
        import subprocess as sp
        from subprocess import run as execute
        import pickle as pkl
        from pickle import loads as deserialize
        import os.path
        import xml.etree.ElementTree as ET
        from . import local_module
    """))
    assert collect_import_aliases(tree) == {
        "operating_system": "os",
        "run_command": "os.system",
        "sp": "subprocess",
        "execute": "subprocess.run",
        "pkl": "pickle",
        "deserialize": "pickle.loads",
        "os": "os",
        "ET": "xml.etree.ElementTree",
    }


# ---------------- PY001 ----------------
@pytest.mark.parametrize("code", ["eval(data)", "exec(code)", "import builtins\nbuiltins.eval(x)"])
def test_py001_detects_eval_exec(code):
    assert rule_ids(code) == ["PY001"]


@pytest.mark.parametrize("code", [
    "model.eval()",                       # 对象方法，不是内置 eval
    "import ast\nast.literal_eval(s)",    # 安全替代方案
    "from mylib import eval\neval(x)",    # 被导入的同名函数覆盖
    "text = 'eval(x)'",                   # 字符串
])
def test_py001_ignores_lookalikes(code):
    assert rule_ids(code) == []


def test_py001_severity_high_for_variable_low_for_constant():
    assert scan("eval(user_input)")[0].severity == Severity.HIGH
    assert scan("eval('1 + 1')")[0].severity == Severity.LOW


# ---------------- PY002 ----------------
@pytest.mark.parametrize("code", [
    "import os\nos.system('whoami')",
    "import os as operating_system\noperating_system.system(cmd)",
    "from os import system\nsystem(cmd)",
    "from os import system as execute\nexecute('whoami')",
    "import os.path\nos.system(cmd)",
])
def test_py002_detects_os_system_and_aliases(code):
    assert rule_ids(code) == ["PY002"]


@pytest.mark.parametrize("code", ["machine.system()", "import platform\nplatform.system()"])
def test_py002_ignores_other_system_calls(code):
    assert rule_ids(code) == []


def test_py002_severity():
    assert scan("import os\nos.system(cmd)")[0].severity == Severity.HIGH
    assert scan("import os\nos.system('whoami')")[0].severity == Severity.LOW


# ---------------- PY003 ----------------
@pytest.mark.parametrize("code", [
    "import subprocess\nsubprocess.run(cmd, shell=True)",
    "import subprocess\nsubprocess.call(cmd, shell=True)",
    "import subprocess\nsubprocess.Popen(cmd, shell=True)",
    "import subprocess as sp\nsp.run(cmd, shell=True)",
    "from subprocess import Popen\nPopen(cmd, shell=True)",
    "from subprocess import run as execute\nexecute(cmd, shell=True)",
])
def test_py003_detects_shell_true(code):
    assert rule_ids(code) == ["PY003"]


@pytest.mark.parametrize("code", [
    "import subprocess\nsubprocess.run(['ls', '-l'])",
    "import subprocess\nsubprocess.run(cmd, shell=False)",
    "import subprocess\nsubprocess.check_output(cmd, shell=True)",  # 不在本规则范围内
    "runner.run(cmd, shell=True)",                                 # 非 subprocess 模块
])
def test_py003_ignores_safe_or_out_of_scope_calls(code):
    assert rule_ids(code) == []


def test_py003_severity():
    assert scan("import subprocess\nsubprocess.run(cmd, shell=True)")[0].severity == Severity.HIGH
    assert scan("import subprocess\nsubprocess.run('dir', shell=True)")[0].severity == Severity.LOW


# ---------------- PY004 ----------------
@pytest.mark.parametrize("code", [
    "import pickle\npickle.loads(raw)",
    "import pickle\npickle.load(f)",
    "import pickle as pkl\npkl.loads(raw)",
    "from pickle import load as deserialize\ndeserialize(f)",
    "from pickle import loads\nloads(raw)",
])
def test_py004_detects_pickle_load(code):
    assert rule_ids(code) == ["PY004"]


@pytest.mark.parametrize("code", [
    "import pickle\npickle.dumps(obj)",
    "import json\njson.loads(raw)",
    "from json import loads\nloads(raw)",
])
def test_py004_ignores_serialization_and_json(code):
    assert rule_ids(code) == []


def test_py004_severity_is_medium():
    assert scan("import pickle\npickle.loads(raw)")[0].severity == Severity.MEDIUM


# ---------------- 其他 ----------------
def test_nested_calls_are_all_detected():
    findings = scan("import os\nos.system(eval(cmd))")
    assert sorted(f.rule_id for f in findings) == ["PY001", "PY002"]


def test_import_inside_function_is_recognized():
    code = """
    def f(cmd):
        import subprocess as s
        s.Popen(cmd, shell=True)
    """
    assert rule_ids(code) == ["PY003"]


# ---------------- 导入别名的作用域 ----------------
def test_import_in_other_function_does_not_hide_finding():
    code = """
    def load_untrusted(blob):
        from pickle import loads
        return loads(blob)

    def load_config(text):
        from json import loads
        return loads(text)
    """
    findings = scan(code)
    assert [(f.rule_id, f.line) for f in findings] == [("PY004", 4)]


def test_import_in_other_function_does_not_hide_alias():
    code = """
    def run(cmd):
        import subprocess as sp
        sp.run(cmd, shell=True)

    def quote(arg):
        import shlex as sp
        return sp.quote(arg)
    """
    assert rule_ids(code) == ["PY003"]


def test_function_alias_does_not_leak_to_other_function():
    code = """
    def a():
        import os as x

    def b(x):
        x.system()
    """
    assert rule_ids(code) == []


def test_module_level_import_is_visible_inside_functions():
    code = """
    import os as o

    def f(cmd):
        o.system(cmd)
    """
    assert rule_ids(code) == ["PY002"]


def test_constant_keyword_argument_is_downgraded():
    assert scan("import subprocess\nsubprocess.run(args='dir', shell=True)")[0].severity == Severity.LOW
    assert scan("import os\nos.system(command='whoami')")[0].severity == Severity.LOW

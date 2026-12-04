"""安全检测规则定义。

每条规则用一个 SecurityRule 对象描述：
- 元数据：编号、名称、说明、严重程度、CWE 编号、风险说明、修复建议；
- 检测条件：targets 是“完整限定名”集合（例如 "os.system"），
  visitor 会先把调用解析成完整限定名（已处理导入别名），再交给规则判断。
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Optional

from ..entities import Severity

CONSTANT_ARGUMENT_NOTE = "本次调用的第一个参数是固定的字符串常量，不包含外部输入，因此严重程度降为低危。"


def has_shell_true(call: ast.Call) -> bool:
    """判断调用中是否显式写了 shell=True。"""
    for keyword in call.keywords:
        if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
            return True
    return False


def first_argument_is_string_constant(call: ast.Call, keyword_name: Optional[str] = None) -> bool:
    """判断命令/代码参数是否为字符串常量。

    参数可以按位置传（os.system("whoami")），也可以按关键字传（os.system(command="whoami")），
    keyword_name 就是这个参数的关键字名称。
    """
    if call.args:
        value = call.args[0]
    else:
        value = next((k.value for k in call.keywords if keyword_name and k.arg == keyword_name), None)
    return isinstance(value, ast.Constant) and isinstance(value.value, str)


@dataclass(frozen=True)
class SecurityRule:
    """一条安全检测规则。"""

    rule_id: str
    name: str
    description: str          # 规则检测什么
    severity: str             # 默认严重程度
    cwe: str
    risk: str                 # 为什么危险
    recommendation: str       # 怎么修复
    targets: frozenset[str]   # 需要匹配的完整限定名
    requires_shell_true: bool = False  # 是否要求调用中出现 shell=True
    lower_if_constant: bool = False    # 第一个参数为字符串常量时是否降为低危
    argument_keyword: Optional[str] = None  # 第一个参数按关键字传递时的名称

    def matches(self, call: ast.Call, qualified_name: str) -> bool:
        """检测条件：函数名命中 targets，并满足附加条件。"""
        if qualified_name not in self.targets:
            return False
        if self.requires_shell_true and not has_shell_true(call):
            return False
        return True

    def assess(self, call: ast.Call) -> tuple[str, str]:
        """返回 (本次调用的严重程度, 补充说明)。"""
        if self.lower_if_constant and first_argument_is_string_constant(call, self.argument_keyword):
            return Severity.LOW, CONSTANT_ARGUMENT_NOTE
        return self.severity, ""


PY001 = SecurityRule(
    rule_id="PY001",
    name="动态代码执行（eval/exec）",
    description="检测对内置函数 eval() 和 exec() 的调用。",
    severity=Severity.HIGH,
    cwe="CWE-95",
    risk="eval()/exec() 会把字符串当作 Python 代码执行。如果字符串来自用户输入、文件或网络，"
         "攻击者可能注入任意代码，导致代码注入（CWE-95）。",
    recommendation="避免对外部数据使用 eval()/exec()。解析字面量请使用 ast.literal_eval()，"
                   "解析配置或数据请使用 json 等专用格式；确需动态行为时，用字典映射到预先定义好的函数。",
    targets=frozenset({"builtins.eval", "builtins.exec"}),
    lower_if_constant=True,
)

PY002 = SecurityRule(
    rule_id="PY002",
    name="操作系统命令执行（os.system）",
    description="检测对 os.system() 的调用，包括 import os as x、from os import system as y 等别名形式。",
    severity=Severity.HIGH,
    cwe="CWE-78",
    risk="os.system() 会把整个字符串交给系统 Shell 执行。如果命令中拼接了外部输入，"
         "攻击者可以通过 &、|、; 等符号追加任意命令，导致操作系统命令注入（CWE-78）。",
    recommendation="改用 subprocess.run([...]) 并以列表形式传递参数（不使用 shell=True）；"
                   "对外部输入进行白名单校验；能用 Python 标准库完成的功能（如文件操作）不要调用系统命令。",
    targets=frozenset({"os.system"}),
    lower_if_constant=True,
    argument_keyword="command",
)

PY003 = SecurityRule(
    rule_id="PY003",
    name="subprocess 启用 Shell 执行",
    description="检测 subprocess.run()、subprocess.call()、subprocess.Popen() 调用中显式出现的 shell=True。",
    severity=Severity.HIGH,
    cwe="CWE-78",
    risk="shell=True 时命令会交给系统 Shell 解析。如果命令字符串包含外部输入，"
         "Shell 元字符会被解释执行，导致操作系统命令注入（CWE-78）。",
    recommendation="去掉 shell=True，把命令写成参数列表，例如 subprocess.run([\"ping\", \"-n\", \"1\", host])；"
                   "必须使用 Shell 时，对输入做严格白名单校验。",
    targets=frozenset({"subprocess.run", "subprocess.call", "subprocess.Popen"}),
    requires_shell_true=True,
    lower_if_constant=True,
    argument_keyword="args",
)

PY004 = SecurityRule(
    rule_id="PY004",
    name="不安全的 pickle 反序列化",
    description="检测对 pickle.load() 和 pickle.loads() 的调用，包括导入别名形式。",
    severity=Severity.MEDIUM,
    cwe="CWE-502",
    risk="pickle 反序列化过程中可以执行任意代码。如果被反序列化的数据来自不可信来源"
         "（用户上传、网络、可被篡改的文件），攻击者可以构造恶意数据执行任意代码（CWE-502）。"
         "如果数据完全由程序自身生成且不可被篡改，风险较低。",
    recommendation="不要反序列化不可信数据；交换数据时使用 json 等纯数据格式；"
                   "确需使用 pickle 时，对数据做签名校验（如 hmac）并确保来源可信。",
    targets=frozenset({"pickle.load", "pickle.loads"}),
)

ALL_RULES: tuple[SecurityRule, ...] = (PY001, PY002, PY003, PY004)

_RULES_BY_ID = {rule.rule_id: rule for rule in ALL_RULES}


def get_rule(rule_id: str) -> SecurityRule:
    """按编号查找规则；编号不存在时抛出 KeyError。"""
    return _RULES_BY_ID[rule_id]

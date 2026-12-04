"""AST 遍历器。

分两遍遍历语法树：
1. ImportAliasCollector：收集所有 import 语句，为每个作用域（模块、函数、类）
   分别建立“本地名称 -> 完整限定名”的别名表；
2. SecurityVisitor：遍历所有函数调用（ast.Call），按“由内向外”的作用域顺序查别名表，
   把被调用的函数解析成完整限定名，再逐条交给安全规则判断，命中则生成 Finding。
"""
from __future__ import annotations

import ast
import textwrap
from typing import Iterable, Optional

from ..entities import Finding
from .rules import ALL_RULES, SecurityRule

# 不需要 import 就能直接调用的内置函数中，规则关心的那几个
BUILTIN_FUNCTIONS = {"eval", "exec"}

# 会产生新作用域的节点：在函数内 import 的名字只在该函数内有效
SCOPE_NODES = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)

# 多行调用最多保存几行源码作为代码片段
MAX_SNIPPET_LINES = 5

AliasTable = dict[str, str]


class ImportAliasCollector(ast.NodeVisitor):
    """第一遍遍历：按作用域收集导入别名。

    例如：
        import os as operating_system      -> {"operating_system": "os"}
        from os import system as run_cmd   -> {"run_cmd": "os.system"}
        import os.path                     -> {"os": "os"}

    结果 scopes 的键是作用域节点（Module / FunctionDef / ...），值是该作用域自己的别名表。
    """

    def __init__(self) -> None:
        self.scopes: dict[ast.AST, AliasTable] = {}
        self._stack: list[AliasTable] = []

    def _visit_scope(self, node: ast.AST) -> None:
        table: AliasTable = {}
        self.scopes[node] = table
        self._stack.append(table)
        self.generic_visit(node)
        self._stack.pop()

    visit_Module = _visit_scope
    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_ClassDef = _visit_scope

    def _record(self, local_name: str, qualified_name: str) -> None:
        if self._stack:
            self._stack[-1][local_name] = qualified_name

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self._record(alias.asname, alias.name)
            else:
                # "import os.path" 在当前作用域绑定的名字是 "os"
                top_level = alias.name.split(".")[0]
                self._record(top_level, top_level)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        # 相对导入（from . import x）指向项目内部模块，与标准库危险函数无关，跳过
        if node.level or not node.module:
            return
        for alias in node.names:
            if alias.name == "*":
                continue  # from x import * 无法静态确定导入了哪些名字
            self._record(alias.asname or alias.name, f"{node.module}.{alias.name}")


def collect_scoped_aliases(tree: ast.AST) -> dict[ast.AST, AliasTable]:
    """遍历整棵语法树，返回每个作用域的别名表。"""
    collector = ImportAliasCollector()
    collector.visit(tree)
    return collector.scopes


def collect_import_aliases(tree: ast.Module) -> AliasTable:
    """只返回模块顶层的别名表（方便查看和测试）。"""
    return collect_scoped_aliases(tree).get(tree, {})


class SecurityVisitor(ast.NodeVisitor):
    """第二遍遍历：检查每一个函数调用节点。"""

    def __init__(
        self,
        file_path: str,
        source_lines: list[str],
        scoped_aliases: dict[ast.AST, AliasTable],
        rules: Iterable[SecurityRule] = ALL_RULES,
    ) -> None:
        self.file_path = file_path
        self.source_lines = source_lines
        self.scoped_aliases = scoped_aliases
        self.rules = tuple(rules)
        self.findings: list[Finding] = []
        self._scope_chain: list[AliasTable] = []  # 从外到内：模块 -> 函数 -> 内层函数

    # ---------- 作用域 ----------
    def _visit_scope(self, node: ast.AST) -> None:
        self._scope_chain.append(self.scoped_aliases.get(node, {}))
        self.generic_visit(node)
        self._scope_chain.pop()

    visit_Module = _visit_scope
    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_ClassDef = _visit_scope

    def lookup_alias(self, name: str) -> Optional[str]:
        """由内向外查找名字对应的完整限定名；没有被导入过则返回 None。"""
        for table in reversed(self._scope_chain):
            if name in table:
                return table[name]
        return None

    # ---------- 检测 ----------
    def visit_Call(self, node: ast.Call) -> None:
        qualified_name = self.resolve_call_name(node.func)
        if qualified_name:
            for rule in self.rules:
                if rule.matches(node, qualified_name):
                    self.findings.append(self._make_finding(rule, node))
        # 继续遍历子节点，这样 os.system(eval(x)) 里嵌套的 eval 也能被发现
        self.generic_visit(node)

    def resolve_call_name(self, func: ast.expr) -> Optional[str]:
        """把被调用的函数表达式解析成完整限定名。

        - eval(x)                         -> "builtins.eval"
        - sp.run(...)  (import subprocess as sp) -> "subprocess.run"
        - run_cmd(...) (from os import system as run_cmd) -> "os.system"
        - model.eval() (model 不是导入的模块) -> "model.eval"（不会命中规则）
        """
        if isinstance(func, ast.Name) and func.id in BUILTIN_FUNCTIONS and self.lookup_alias(func.id) is None:
            return f"builtins.{func.id}"
        return self._dotted_name(func)

    def _dotted_name(self, node: ast.expr) -> Optional[str]:
        """递归解析 a.b.c 形式的名称，最左边的名字会先查别名表。"""
        if isinstance(node, ast.Name):
            return self.lookup_alias(node.id) or node.id
        if isinstance(node, ast.Attribute):
            base = self._dotted_name(node.value)
            return f"{base}.{node.attr}" if base else None
        # 例如 get_module().system()、obj[0].run()，无法静态确定，返回 None
        return None

    # ---------- 生成结果 ----------
    def _make_finding(self, rule: SecurityRule, node: ast.Call) -> Finding:
        severity, note = rule.assess(node)
        description = f"{rule.risk}{note}" if note else rule.risk
        return Finding(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            severity=severity,
            file_path=self.file_path,
            line=node.lineno,
            column=self._character_column(node.lineno, node.col_offset),
            snippet=self._source_snippet(node),
            description=description,
            recommendation=rule.recommendation,
            cwe=rule.cwe,
        )

    def _character_column(self, line_no: int, byte_offset: int) -> int:
        """把 ast 的 col_offset（UTF-8 字节偏移，从 0 开始）换算成字符列号（从 1 开始）。

        例如 x = '中文'; eval(y) 中，eval 前面有 10 个字符，但占 14 个字节。
        """
        if 1 <= line_no <= len(self.source_lines):
            prefix = self.source_lines[line_no - 1].encode("utf-8")[:byte_offset]
            return len(prefix.decode("utf-8", errors="replace")) + 1
        return byte_offset + 1

    def _source_snippet(self, node: ast.Call) -> str:
        """取出调用对应的源码。单行调用就是那一行；跨多行的调用取完整的几行（最多 5 行）。"""
        start = node.lineno
        if not 1 <= start <= len(self.source_lines):
            return ""
        end = node.end_lineno or start
        last = min(end, start + MAX_SNIPPET_LINES - 1)
        text = textwrap.dedent("\n".join(self.source_lines[start - 1:last])).strip()
        return text + "\n…" if last < end else text

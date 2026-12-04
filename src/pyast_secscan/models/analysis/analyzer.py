"""分析器：读取源码 -> ast.parse() 生成语法树 -> 遍历检测 -> 返回结构化结果。

注意：整个过程只“读取并解析”源码，从不执行被扫描的代码。
"""
from __future__ import annotations

import ast
import tokenize
from pathlib import Path
from typing import Iterable, Union

from ..entities import FileAnalysisResult, Finding
from .rules import ALL_RULES, SecurityRule
from .visitor import SecurityVisitor, collect_scoped_aliases

PathLike = Union[str, Path]

# 单个文件的大小上限。ast.parse() 是 C 代码，解析期间不释放 GIL，
# 实测约 0.4 秒/MB；超大文件（通常是自动生成的代码）会让界面卡顿，因此跳过并单独报告。
MAX_FILE_SIZE_BYTES = 1024 * 1024


def read_source(path: PathLike) -> str:
    """读取 Python 源文件。

    tokenize.open() 会按照 PEP 263 识别文件开头的编码声明（如 # -*- coding: gbk -*-）
    和 UTF-8 BOM，没有声明时默认 UTF-8。
    """
    with tokenize.open(path) as file:
        return file.read()


def split_source_lines(source: str) -> list[str]:
    """按 Python 解析器的规则（\\r\\n、\\r、\\n）拆分行，保证行号与 AST 一致。

    不直接使用 str.splitlines()，因为它还会在 \\x0c 等字符处换行，导致行号错位。
    """
    return source.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def parse_source(source: str, filename: str = "<unknown>") -> ast.Module:
    """把源代码字符串解析成抽象语法树。语法错误时抛出 SyntaxError。"""
    return ast.parse(source, filename=filename)


def analyze_tree(
    tree: ast.AST,
    source: str,
    filename: str,
    rules: Iterable[SecurityRule] = ALL_RULES,
) -> list[Finding]:
    """对已经生成的语法树执行检测，结果按行号、列号排序。"""
    aliases = collect_scoped_aliases(tree)  # 第一遍：按作用域收集导入别名
    visitor = SecurityVisitor(filename, split_source_lines(source), aliases, rules)
    visitor.visit(tree)                      # 第二遍：检测危险调用
    return sorted(visitor.findings, key=lambda f: (f.line, f.column, f.rule_id))


def analyze_source(source: str, filename: str = "<unknown>") -> list[Finding]:
    """分析一段源代码字符串。语法错误时抛出 SyntaxError（由调用者处理）。"""
    tree = parse_source(source, filename)
    return analyze_tree(tree, source, filename)


def _failure(file_path: str, error: BaseException, message: str, line: int | None = None) -> FileAnalysisResult:
    return FileAnalysisResult(
        file_path=file_path,
        success=False,
        error_type=type(error).__name__,
        error_message=message,
        error_line=line,
    )


def analyze_file(path: PathLike) -> FileAnalysisResult:
    """分析单个文件。任何读取或解析错误都会被记录到结果中，而不会抛出异常。"""
    file_path = str(path)

    # 第 1 步：检查大小并读取源码
    try:
        size = Path(path).stat().st_size
        if size > MAX_FILE_SIZE_BYTES:
            return FileAnalysisResult(
                file_path=file_path, success=False, error_type="FileTooLarge",
                error_message=f"文件过大（{size / 1024 / 1024:.1f} MB），超过 {MAX_FILE_SIZE_BYTES // 1024 // 1024} MB 上限，已跳过",
            )
        source = read_source(path)
    except SyntaxError as error:  # tokenize 发现编码声明无效时抛出 SyntaxError
        return _failure(file_path, error, f"编码声明无效：{error.msg}", error.lineno)
    except UnicodeDecodeError as error:
        return _failure(file_path, error, f"文件编码无法识别（{error.encoding}）：{error.reason}")
    except OSError as error:
        return _failure(file_path, error, f"无法读取文件：{error.strerror or error}")

    # 第 2、3 步：解析并检测
    try:
        findings = analyze_source(source, file_path)
    except SyntaxError as error:
        # 源码中含有空字节时，Python 3.12 抛出没有行号的 SyntaxError
        where = f"（第 {error.lineno} 行）" if error.lineno else ""
        return _failure(file_path, error, f"语法错误{where}：{error.msg}", error.lineno)
    except (ValueError, RecursionError, MemoryError) as error:
        # ValueError：旧版本 Python 遇到空字节时抛出；RecursionError：嵌套过深的表达式
        return _failure(file_path, error, f"无法解析：{error}")

    return FileAnalysisResult(file_path=file_path, success=True, findings=findings)

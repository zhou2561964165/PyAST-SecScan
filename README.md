# PyAST-SecScan

基于 Python AST 的危险函数调用静态检测工具。使用 PySide6 提供桌面界面，SQLite 保存扫描历史。

工具读取、解析待检查的 Python 源码，不导入或执行目标文件。结果包含规则、风险等级、文件、行列、代码片段和修改建议。**规则命中表示潜在风险，需人工复核；零告警不能证明整体安全。**

## 文件名称与中文用途

中文说明标注在下方，例如 **`main.py`：主程序入口**。实际文件名保留原样，便于正常导入和运行。

### 根目录

| 文件或目录 | 中文用途 |
| --- | --- |
| [main.py](main.py) | **主程序入口**：设置源码导入路径并启动应用 |
| [run.bat](run.bat) | Windows 一键启动脚本，准备环境并启动主程序 |
| [run_tests.bat](run_tests.bat) | Windows 自动化测试启动脚本 |
| [requirements.txt](requirements.txt) | 依赖清单：PySide6、pytest |
| [pyproject.toml](pyproject.toml) | 项目信息、Python 版本要求及 pytest 配置 |
| [.gitignore](.gitignore) | Git 忽略配置，排除运行数据、环境和多余文档 |
| [src/pyast_secscan/](src/pyast_secscan/) | 应用源代码 |
| [cases/](cases/) | 机制演示与局限案例源码 |
| [samples/](samples/) | 危险调用、安全对照与语法错误样例 |
| [tests/](tests/) | 自动化测试源码 |
| [data/pyast_secscan.demo.db](data/pyast_secscan.demo.db) | 样例数据库：3次扫描、36条结果，采用相对路径 |
| [README.md](README.md) | 仓库说明、文件用途及运行方法 |

### 应用源代码

以下路径均相对于 `src/pyast_secscan/`。

| 文件 | 中文用途 |
| --- | --- |
| [app.py](src/pyast_secscan/app.py) | 应用初始化：配置主题，组装界面、数据库和控制器 |
| [__init__.py](src/pyast_secscan/__init__.py) | 包初始化及应用名称、版本信息 |
| [controllers/main_controller.py](src/pyast_secscan/controllers/main_controller.py) | 主控制器：协调目标选择、扫描、筛选、历史和导出 |
| [controllers/scan_worker.py](src/pyast_secscan/controllers/scan_worker.py) | 后台扫描工作对象：执行扫描，发送进度及完成／失败信号 |
| [models/analysis/analyzer.py](src/pyast_secscan/models/analysis/analyzer.py) | 源码分析入口：读取编码、生成AST、组织分析与异常处理 |
| [models/analysis/visitor.py](src/pyast_secscan/models/analysis/visitor.py) | AST遍历：收集导入别名、还原调用名称并生成检测结果 |
| [models/analysis/rules.py](src/pyast_secscan/models/analysis/rules.py) | 四类安全规则：匹配条件、风险等级与修改建议 |
| [models/entities.py](src/pyast_secscan/models/entities.py) | 数据实体：检测结果、单文件状态、扫描汇总及历史记录 |
| [models/scanner.py](src/pyast_secscan/models/scanner.py) | 文件收集与批量扫描：排除目录、去重、进度和取消检查 |
| [models/finding_filter.py](src/pyast_secscan/models/finding_filter.py) | 结果筛选与源码上下文读取 |
| [models/database.py](src/pyast_secscan/models/database.py) | SQLite建表、扫描保存、历史查询和删除 |
| [models/report_exporter.py](src/pyast_secscan/models/report_exporter.py) | JSON／CSV报告导出及CSV单元格前缀处理 |
| [views/main_window.py](src/pyast_secscan/views/main_window.py) | 主窗口：组合页面，提供文件选择与消息提示 |
| [views/scan_panel.py](src/pyast_secscan/views/scan_panel.py) | 扫描面板：目标选择、开始／停止、进度与失败入口 |
| [views/dashboard_view.py](src/pyast_secscan/views/dashboard_view.py) | 统计区：文件数、解析成功数和风险等级数量 |
| [views/findings_view.py](src/pyast_secscan/views/findings_view.py) | 检测结果页：表格、排序筛选、源码详情及导出按钮 |
| [views/history_view.py](src/pyast_secscan/views/history_view.py) | 扫描历史页：列表、重新打开与删除历史 |
| [views/styles.py](src/pyast_secscan/views/styles.py) | 界面配色、字体和样式表 |

`controllers/`、`models/`、`models/analysis/`、`views/` 各自的 `__init__.py` 用于包初始化和模块组织。

### 样例与测试

| 文件 | 中文用途 |
| --- | --- |
| [cases/case1_direct.py](cases/case1_direct.py) | 直接调用案例：`os.system(cmd)` |
| [cases/case2_alias.py](cases/case2_alias.py) | 导入别名案例：`import os as o` 后调用 `o.system(cmd)` |
| [cases/case3_comment_string.py](cases/case3_comment_string.py) | 文字对照：注释和字符串含敏感名称但无对应调用 |
| [cases/case4_method.py](cases/case4_method.py) | 同名对象方法对照：自定义 `model.eval()` |
| [cases/limits_sample.py](cases/limits_sample.py) | 局限案例：动态调用、赋值别名、变量Shell参数及同名函数误报 |
| [samples/vulnerable_sample.py](samples/vulnerable_sample.py) | 四类规则的危险调用样例，包含18处预期命中 |
| [samples/safe_sample.py](samples/safe_sample.py) | 安全对照样例，检查当前规则是否产生多余报告 |
| [samples/syntax_error_sample.py](samples/syntax_error_sample.py) | 故意包含语法错误，检查失败处理 |
| [tests/conftest.py](tests/conftest.py) | pytest公共配置、样例路径及预期标注读取 |
| [tests/test_analyzer.py](tests/test_analyzer.py) | 分析器测试：解析、读取、异常及源码定位 |
| [tests/test_rules.py](tests/test_rules.py) | 规则测试：名称、别名、Shell条件与等级 |
| [tests/test_cases.py](tests/test_cases.py) | 演示案例与已知局限行为回归测试 |
| [tests/test_scanner.py](tests/test_scanner.py) | 扫描测试：目标收集、排除、去重、进度和取消 |
| [tests/test_finding_filter.py](tests/test_finding_filter.py) | 筛选逻辑与源码上下文测试 |
| [tests/test_database.py](tests/test_database.py) | 数据库保存、读取、删除及异常测试 |
| [tests/test_exporter.py](tests/test_exporter.py) | JSON／CSV内容及单元格处理测试 |
| [tests/test_gui_workflow.py](tests/test_gui_workflow.py) | 界面集成流程与线程生命周期测试 |

## 安装与启动

仓库提供源码与样例数据库，不包含 Python 解释器、`.venv` 或 `.runtime` 离线运行环境。桌面离线交付ZIP与本仓库源码包是两种分发方式。

### Windows 一键启动

先安装符合依赖要求的 Python，并使 `python` 命令可用。项目配置要求 Python 3.10及以上，已有开发验证环境为 Windows 64位、Python 3.12.9；实际依赖支持范围还取决于安装版本。

```powershell
git clone https://github.com/zhou2561964165/PyAST-SecScan.git
cd PyAST-SecScan
.\run.bat
```

也可双击 `run.bat`。源码首次启动会创建虚拟环境，在缺少PySide6界面依赖时联网安装 `requirements.txt`；安装后扫描过程在本地运行。

### 手动安装

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

## 使用方法

1. 点击“选择 Python 文件”或“选择项目目录”。
2. 点击“开始扫描”，等待分析结束。
3. 选中结果记录，查看源码、行列、风险说明与建议。
4. 按规则、等级或路径筛选，按需导出JSON或CSV。
5. 在“扫描历史”重新打开记录。导出包含当前扫描全部结果，不受显示筛选影响。

扫描中按钮变为“停止扫描”。取消主要在每个文件开始前检查，不能立即打断当前分析或前期目录收集。

样例用于扫描，不要为了查看检测效果直接运行其中的危险调用；语法错误样例故意无法正常解析。

## 数据库说明

应用实际使用 `data/pyast_secscan.db`。首次启动按 [database.py](src/pyast_secscan/models/database.py) 中的结构创建，该运行数据库不提交Git。

仓库另提供 `data/pyast_secscan.demo.db`。希望预载样例历史时，在**应用关闭且运行数据库尚不存在**的情况下执行：

```powershell
Copy-Item -LiteralPath .\data\pyast_secscan.demo.db -Destination .\data\pyast_secscan.db
```

如运行数据库已经存在，请保留原数据，不用样例直接覆盖。样例库不会自动加载，需要上述复制步骤。正常通过 `run.bat` 启动时，工作目录是项目根目录，样例相对路径可指向仓库内文件。

| 表 | 用途 |
| --- | --- |
| `scan_sessions` | 扫描目标、时间、文件数、解析成功／失败数及结果数 |
| `scan_findings` | 所属扫描、规则、文件位置、源码片段、风险说明及建议 |

历史不保存完整源码快照或全部逐文件失败详情。源文件移动或修改后，历史记录不保证与当前内容一致。

## 检测规则与范围

| 编号 | 检测目标 | 主要条件 |
| --- | --- | --- |
| PY001 | 内置 `eval()`、`exec()` | 名称还原后命中规则目标 |
| PY002 | `os.system()` | 直接调用或受支持的导入别名 |
| PY003 | `subprocess.run()`、`call()`、`Popen()` | 显式 `shell=True`，值为布尔常量 |
| PY004 | `pickle.load()`、`loads()` | 直接调用或受支持的导入别名 |

先按作用域收集导入别名，再遍历调用并匹配规则。`ast` 提供解析器和节点访问机制，项目代码实现别名处理、规则判断及结果组织。

当前主要限制：

- 不做完整赋值传播、控制流、污点或跨文件绑定分析。
- 动态导入、动态属性、星号导入及某些名称遮蔽可能造成误报或漏报。
- `shell=变量`、`shell=1` 及通过映射展开传参不满足当前PY003的显式布尔条件。
- 大于1 MiB（1,048,576字节）的文件跳过并记录；读取、编码或解析失败的文件未完成检测。
- 前三类规则对主要参数为字符串常量的情况降级，仅是复核优先级策略，不证明命令或代码无害。

## 运行测试

先安装依赖，再运行：

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

也可使用 `run_tests.bat`。测试覆盖分析器、规则、扫描、筛选、数据库、导出和界面工作流程，运行结果以本机实际输出为准。

## 仓库提交范围

包含源码、脚本、配置、样例、测试、样例数据库和本说明。论文、任务书、PPT、答辩手册、长篇 `docs/` 文档、本机扫描历史、导出报告、虚拟环境与缓存不提交。

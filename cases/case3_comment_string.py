"""案例3：注释和字符串里写着危险调用，但代码并没有真正调用，不应报告。"""
import os

# 不要在这里调用 os.system(cmd)
TIP = "os.system(cmd) 会把命令交给系统 Shell 执行"


def show_tip():
    print(TIP)
    return os.getcwd()

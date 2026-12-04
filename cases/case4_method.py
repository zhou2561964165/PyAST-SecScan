"""案例4：自定义类里有一个与内置函数同名的 eval 方法，调用它不应报告。"""


class Model:
    def eval(self):
        return "进入评估模式"


def predict():
    model = Model()
    model.eval()

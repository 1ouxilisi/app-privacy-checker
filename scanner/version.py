# -*- coding: utf-8 -*-
"""产品版本单一来源。

对外出现的所有版本号（CLI 横幅、--help、JSON 报告 tool_version）都从这里取，
避免出现"官网写 v19.0、命令行打 v5.0、报告里写 4.0"这种口径分裂。
"""

__version__ = "19.20"
PRODUCT_NAME = "App 隐私合规检测平台"

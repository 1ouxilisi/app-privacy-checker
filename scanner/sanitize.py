"""
字符串清洗工具 v10.0
用于清洗检测结果中的非法字符，确保 XML/Word/PDF 兼容。
移除 NULL 字节、控制字符，保留可打印字符和常见空白。
"""
import re
from typing import Any, Dict, List, Union


# XML 1.0 允许的字符范围：#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]
# 移除控制字符（除了 \t \n \r）和 NULL 字节
_ILLEGAL_XML_CHARS = re.compile(
    r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]'
)

# 非打印字符（更严格的清洗）
_NON_PRINTABLE = re.compile(
    r'[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]'
)


def sanitize_string(value: Any, max_length: int = 0) -> str:
    """
    清洗字符串，移除 XML 非法字符和控制字符。
    
    Args:
        value: 输入值（任意类型，会转为字符串）
        max_length: 最大长度，0 表示不限制
    
    Returns:
        清洗后的字符串
    """
    if value is None:
        return ""
    
    # 转为字符串
    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:
            return ""
    
    # 移除 NULL 字节和控制字符
    value = _ILLEGAL_XML_CHARS.sub("", value)
    
    # 替换其他不可见字符为空格
    value = value.replace("\x00", "")
    
    # 限制长度
    if max_length > 0 and len(value) > max_length:
        value = value[:max_length] + "..."
    
    return value


def sanitize_dict(data: Dict, max_length: int = 0) -> Dict:
    """
    递归清洗字典中的所有字符串值。
    """
    if not isinstance(data, dict):
        return data
    
    result = {}
    for key, value in data.items():
        clean_key = sanitize_string(key, max_length) if isinstance(key, str) else key
        if isinstance(value, str):
            result[clean_key] = sanitize_string(value, max_length)
        elif isinstance(value, dict):
            result[clean_key] = sanitize_dict(value, max_length)
        elif isinstance(value, list):
            result[clean_key] = sanitize_list(value, max_length)
        else:
            result[clean_key] = value
    return result


def sanitize_list(data: List, max_length: int = 0) -> List:
    """
    递归清洗列表中的所有字符串值。
    """
    if not isinstance(data, list):
        return data
    
    result = []
    for item in data:
        if isinstance(item, str):
            result.append(sanitize_string(item, max_length))
        elif isinstance(item, dict):
            result.append(sanitize_dict(item, max_length))
        elif isinstance(item, list):
            result.append(sanitize_list(item, max_length))
        else:
            result.append(item)
    return result


def sanitize_results(results: List[Dict], max_length: int = 500) -> List[Dict]:
    """
    清洗检测结果列表，确保所有字符串字段 XML 兼容。
    
    Args:
        results: 检测结果列表
        max_length: 单个字符串最大长度（默认 500 字符）
    
    Returns:
        清洗后的检测结果列表
    """
    return sanitize_list(results, max_length)


def contains_illegal_chars(value: Any) -> bool:
    """
    检查字符串是否包含 XML 非法字符。
    """
    if not isinstance(value, str):
        return False
    return bool(_ILLEGAL_XML_CHARS.search(value))


def find_illegal_positions(value: str) -> List[int]:
    """
    查找字符串中非法字符的位置。
    """
    if not isinstance(value, str):
        return []
    return [m.start() for m in _ILLEGAL_XML_CHARS.finditer(value)]


# 便捷函数
def clean(value: Any, max_length: int = 0) -> str:
    """便捷清洗函数"""
    return sanitize_string(value, max_length)

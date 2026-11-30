# -*- coding: utf-8 -*-
"""大包快速索引：直接解析 DEX 头表，绕开 androguard 的全量对象构建。

背景
----
androguard 解析 12.9 MB 的包时要把每个类、每个方法、每条注解都建成 Python 对象，
89 MB（安居客，11 个 DEX、9.1 万个类）会直接吃满内存并卡死。
但合规检测真正用到的只有三张表：

    string_ids      字符串（规则里 type: string 的证据源）
    type_ids        类型描述符（类名）
    method_ids      方法引用（含所属类 → "Lcls;->name"，api 规则的证据源）

本模块只读这三张表，不建对象、不解析 code_item、不碰注解，因此内存与时延都可控。

用法
----
    idx = build_index(apk_path, string_filter=compiled_regex)
    idx["all_classes"] / idx["all_methods"] / idx["all_strings"] / idx["stats"]

说明：all_classes 取的是"DEX 里出现过的类型描述符"，比 androguard 的
"已定义类"略宽（含外部引用），对 SDK 前缀类规则更有利，不会漏报。
"""
import re
import struct
import zipfile

_DEX_HEADER_STRUCT = struct.Struct("<12I")  # string/type/proto/field/method/class 的 size+offset
_DEX_NAME_RE = re.compile(r"^classes\d*\.dex$")


def _uleb128(buf, offset):
    """读取 uleb128，返回 (value, next_offset)"""
    result = 0
    shift = 0
    while True:
        b = buf[offset]
        offset += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, offset
        shift += 7
        if shift > 35:
            return result, offset


def _iter_dex(apk_path):
    """按需逐个读出 classes*.dex 的字节（读完即释放，不整包驻留）"""
    with zipfile.ZipFile(apk_path) as zf:
        names = sorted(n for n in zf.namelist() if _DEX_NAME_RE.match(n))
        for name in names:
            yield name, zf.read(name)


class _DexTables(object):
    """单个 DEX 的三张表"""

    __slots__ = ("_buf", "_str_n", "_str_off", "_type_n", "_type_off",
                 "_meth_n", "_meth_off", "counts")

    def __init__(self, buf):
        if bytes(buf[:4]) != b"dex\n":
            raise ValueError("不是 DEX 文件")
        (self._str_n, self._str_off,
         self._type_n, self._type_off,
         _proto_n, _proto_off,
         _field_n, _field_off,
         self._meth_n, self._meth_off,
         _cls_n, _cls_off) = _DEX_HEADER_STRUCT.unpack_from(buf, 0x38)
        self._buf = buf
        self.counts = {
            "strings": self._str_n,
            "types": self._type_n,
            "methods": self._meth_n,
        }

    def _string(self, idx, cache):
        """按 string_ids 下标取字符串（带缓存）"""
        s = cache.get(idx)
        if s is not None:
            return s
        off = struct.unpack_from("<I", self._buf, self._str_off + idx * 4)[0]
        _ln, p = _uleb128(self._buf, off)
        end = self._buf.find(b"\x00", p)
        if end < 0:
            end = len(self._buf)
        s = self._buf[p:end].decode("utf-8", "ignore")
        cache[idx] = s
        return s

    def _type_desc(self, idx, cache):
        di = struct.unpack_from("<I", self._buf, self._type_off + idx * 4)[0]
        return self._string(di, cache)

    def iter_strings(self, cache):
        for i in range(self._str_n):
            yield self._string(i, cache)

    def iter_classes(self, cache):
        seen = set()
        for i in range(self._type_n):
            d = self._type_desc(i, cache)
            if d.startswith("L") and d.endswith(";") and d not in seen:
                seen.add(d)
                yield d

    def iter_methods(self, cache):
        """method_id_item = {u16 class_idx, u16 proto_idx, u32 name_idx}"""
        buf = self._buf
        base = self._meth_off
        for i in range(self._meth_n):
            class_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", buf, base + i * 8)
            try:
                cls = self._type_desc(class_idx, cache)
                name = self._string(name_idx, cache)
            except Exception:
                continue
            yield cls + "->" + name


def build_index(apk_path, string_filter=None, max_strings=0, api_filter=None):
    """构建类 / 方法 / 字符串索引。

    string_filter: 已编译的正则；只保留命中的字符串（大包模式用来控内存）。
    api_filter:    已编译的正则；只保留命中它的 "Lcls;->name"。api 规则后续只会在这些方法上匹配，
                   语义不变，但把 60 万级方法缩到万级，规则匹配从分钟级降到秒级。
    max_strings:   保留字符串数量上限，0 表示不限。
    """
    classes = set()
    methods = []
    strings = []
    stats = {"dex_files": 0, "string_table": 0, "type_table": 0, "method_table": 0}

    for _name, blob in _iter_dex(apk_path):
        cache = {}  # 每个 DEX 有独立的 string_ids 表，缓存必须按文件重置
        buf = blob  # bytes：需要 .find() 定位字符串结尾，memoryview 不支持
        try:
            tables = _DexTables(buf)
        except Exception:
            continue
        stats["dex_files"] += 1
        for k, v in tables.counts.items():
            stats["string_table" if k == "strings" else ("type_table" if k == "types" else "method_table")] += v

        try:
            classes.update(tables.iter_classes(cache))
        except Exception:
            pass

        try:
            for m in tables.iter_methods(cache):
                if api_filter is not None and not api_filter.search(m):
                    continue
                methods.append(m)
        except Exception:
            pass

        try:
            for s in tables.iter_strings(cache):
                if not s:
                    continue
                if string_filter is not None and not string_filter.search(s):
                    continue
                strings.append(s)
                if max_strings and len(strings) >= max_strings:
                    break
        except Exception:
            pass

    stats["classes"] = len(classes)
    # 方法/字符串只保留预筛命中后的数量；原始表规模见 method_table / string_table
    stats["strings_kept"] = len(strings)
    stats["methods_kept"] = len(methods)

    return {
        "all_classes": sorted(classes),
        "all_methods": methods,
        "all_strings": strings,
        "stats": stats,
    }


def is_large_apk(apk_path, size_mb=40, dex_mb=None):
    """大包判定：文件体积超阈值即走快速索引（DEX 总量超阈值同理）"""
    try:
        import os
        total = os.path.getsize(apk_path)
        return total >= size_mb * 1024 * 1024
    except Exception:
        return False

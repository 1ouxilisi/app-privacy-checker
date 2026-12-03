# -*- coding: utf-8 -*-
"""调用点索引：把"某个系统 API 被谁调用"从 DEX 字节码里读出来。

为什么需要
----------
规则引擎原先拿 DEX 的 method_ids 表当证据源，那只是"引用过这个方法"，
既不知道是谁引用的，也区分不了"应用自己在采集"还是"依赖库顺手带进来"。
结果两个方向都错：

* 小包（<40MB，标准解析）只登记类里声明的方法，系统 API 的调用根本看不见 → 漏报
* 大包（≥40MB，快速索引）能看见引用，但拿不到调用者 → 把 OkHttp/AndroidX 的
  标准实现判成高风险

本模块直接扫 code_item 里的指令，得到两类索引：

* ``call_sites``：被调用的方法 -> 调用方类（invoke-* 指令）
* ``ref_sites`` ：被引用的类型/字段所属的类 -> 调用方类（const-class / iget / sget 等）

第二类是为了 ``Landroid/provider/ContactsContract`` 这种"类前缀"规则准备的：
读通讯录的代码往往是 ``query(ContactsContract.Contacts.CONTENT_URI)``，
ContactsContract 只作为字段常量出现，没有 invoke，只看方法调用会漏。

不建 androguard 对象，只按表偏移读写，因此大包也能在秒级完成。

用法
----
    idx = build_call_site_index(apk_path, api_filter=compiled_regex,
                                class_filter=("Landroid/provider/ContactsContract",))
    idx["call_sites"]["Landroid/telephony/TelephonyManager;->getImei"] -> ["Lcom/app/Foo", ...]
    idx["ref_sites"]["Landroid/provider/ContactsContract$Contacts;"] -> [...]
"""
from array import array
import re
import struct
import zipfile

_DEX_NAME_RE = re.compile(r"^classes\d*\.dex$")

# header 里我们要的字段：string_ids / type_ids / proto_ids / field_ids / method_ids / class_defs
_HEADER = struct.Struct("<12I")
# class_def_item 固定 8 个 u32
_CLASS_DEF = struct.Struct("<8I")

# invoke-* 指令：0x6e-0x72（普通）、0x74-0x78（/range）
_INVOKE_OPS = frozenset(list(range(0x6e, 0x73)) + list(range(0x74, 0x79)))
# 0xfa/0xfb invoke-polymorphic(4 单元)，0xfc/0xfd invoke-custom(3 单元)
_INVOKE_POLY = frozenset((0xfa, 0xfb))
_INVOKE_CUSTOM = frozenset((0xfc, 0xfd))

# 带 type_idx 的指令：const-class / check-cast / instance-of / new-instance / new-array / filled-new-array
_TYPE_REF_OPS = frozenset((0x1c, 0x1f, 0x20, 0x22, 0x23, 0x24, 0x25))
# 带 field_idx 的指令：iget/iput(0x52-0x5f) 与 sget/sput(0x60-0x6d)
_FIELD_REF_OPS = frozenset(list(range(0x52, 0x5e)) + list(range(0x60, 0x6e)))

# 带 string_idx 的指令：const-string(0x1a) / const-string/jumbo(0x1b)
_CONST_STRING_OPS = frozenset((0x1a, 0x1b))
# 运行时权限申请入口：只要方法体里出现这些调用，就说明这个应用会真的弹权限框
_PERM_REQUEST_HINTS = ("->requestPermissions", "->requestPermission(")

# 敏感基类：继承/实现它们，类名被混淆也能判定性质。
#   javax/net/ssl/*  -> 自定义证书校验（TrustManager）
#   android/webkit/* -> WebView 客户端实现（JS 桥、URL 拦截）
_SENSITIVE_BASES = ("Ljavax/net/ssl/", "Landroid/webkit/")

# Dalvik 指令长度表（单位：16 位 code unit）。
# 必须按长度跳，不能"不是 invoke 就跳 1 个单元"——否则会把操作数当成 opcode，
# 读出一批随机 method_idx，凭空造出不存在的调用方。
_INSN_LEN = [1] * 256
for _op in (0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20,
            0x22, 0x23, 0x29, 0x2d, 0x2e, 0x2f, 0x30, 0x31,
            0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d,
            0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
            0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b,
            0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
            0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
            0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
            0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
            0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
            0xe0, 0xe1, 0xe2, 0xfe, 0xff):
    _INSN_LEN[_op] = 2
for _op in (0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26, 0x2a, 0x2b, 0x2c,
            0x6e, 0x6f, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78,
            0xfc, 0xfd):
    _INSN_LEN[_op] = 3
for _op in (0x18, 0xfa, 0xfb):
    _INSN_LEN[_op] = (4 if _op in _INVOKE_POLY else 5)


def _uleb128(buf, offset):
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
    with zipfile.ZipFile(apk_path) as zf:
        for name in sorted(n for n in zf.namelist() if _DEX_NAME_RE.match(n)):
            yield name, zf.read(name)


class _Dex(object):
    """只做本模块需要的事：类型/字段/方法名解析 + 遍历所有方法的指令"""

    __slots__ = ("buf", "_str_n", "_str_off", "_type_n", "_type_off",
                 "_field_n", "_field_off", "_meth_n", "_meth_off",
                 "_cls_n", "_cls_off", "_cache", "_mref")

    def __init__(self, buf):
        if bytes(buf[:4]) != b"dex\n":
            raise ValueError("不是 DEX 文件")
        (self._str_n, self._str_off,
         self._type_n, self._type_off,
         _proto_n, _proto_off,
         self._field_n, self._field_off,
         self._meth_n, self._meth_off,
         self._cls_n, self._cls_off) = _HEADER.unpack_from(buf, 0x38)
        self.buf = buf
        self._cache = {}
        self._mref = {}

    def _string(self, idx):
        s = self._cache.get(idx)
        if s is not None:
            return s
        off = struct.unpack_from("<I", self.buf, self._str_off + idx * 4)[0]
        _ln, p = _uleb128(self.buf, off)
        end = self.buf.find(b"\x00", p)
        if end < 0:
            end = len(self.buf)
        s = self.buf[p:end].decode("utf-8", "ignore")
        self._cache[idx] = s
        return s

    def type_desc(self, idx):
        di = struct.unpack_from("<I", self.buf, self._type_off + idx * 4)[0]
        return self._string(di)

    def method_ref(self, idx):
        """method_id_item -> "Lcls;->name"，越界返回 None"""
        if idx >= self._meth_n:
            return None
        cached = self._mref.get(idx)
        if cached is not None:
            return cached
        base = self._meth_off + idx * 8
        class_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", self.buf, base)
        try:
            ref = self.type_desc(class_idx) + "->" + self._string(name_idx)
        except Exception:
            return None
        self._mref[idx] = ref
        return ref

    def field_class(self, idx):
        """field_id_item -> 所属类描述符，越界返回 None"""
        if idx >= self._field_n:
            return None
        base = self._field_off + idx * 8
        class_idx = struct.unpack_from("<H", self.buf, base)[0]
        try:
            return self.type_desc(class_idx)
        except Exception:
            return None

    def matching_method_ids(self, api_filter):
        """预先算出命中规则的方法引用下标集合。

        指令循环里做 100 万次"解出方法名再跑正则"太贵；改成每个 DEX 只解一遍
        method_ids（十万级），后面全是整数集合查询。
        """
        hit = set()
        for i in range(self._meth_n):
            ref = self.method_ref(i)
            if ref and api_filter.search(ref):
                hit.add(i)
        return hit

    def matching_type_ids(self, class_filter):
        """类前缀命中的 type 下标集合（const-class / new-instance 等指令用）"""
        hit = set()
        prefixes = tuple(class_filter)
        if not prefixes:
            return hit
        for i in range(self._type_n):
            try:
                d = self.type_desc(i)
            except Exception:
                continue
            if d.startswith(prefixes):
                hit.add(i)
        return hit

    def matching_field_ids(self, class_filter):
        """字段所属类命中前缀的 field 下标集合（iget/sget 等指令用）"""
        hit = set()
        prefixes = tuple(class_filter)
        if not prefixes:
            return hit
        for i in range(self._field_n):
            c = self.field_class(i)
            if c and c.startswith(prefixes):
                hit.add(i)
        return hit

    def permission_string_ids(self, prefix="android.permission."):
        """字符串表里所有权限名的下标 -> 权限名。

        只收 android.permission.* 前缀：一张字符串表动辄几十万条，
        全量留在内存没有意义；权限名总共也就几十条。
        """
        out = {}
        for i in range(self._str_n):
            try:
                s = self._string(i)
            except Exception:
                continue
            if s.startswith(prefix):
                out[i] = s
        return out

    def request_permission_method_ids(self):
        """方法引用里 requestPermissions 的下标集合（每个 DEX 只算一遍）"""
        hit = set()
        for i in range(self._meth_n):
            ref = self.method_ref(i)
            if ref and any(h in ref for h in _PERM_REQUEST_HINTS):
                hit.add(i)
        return hit

    def iter_methods(self):
        """yield (class_desc, method_name, code_off)"""
        buf = self.buf
        for i in range(self._cls_n):
            try:
                (class_idx, _flags, _super, _ifaces, _src,
                 _anno, class_data_off, _static_vals) = _CLASS_DEF.unpack_from(
                    buf, self._cls_off + i * 32)
                cls = self.type_desc(class_idx)
            except Exception:
                continue
            if not class_data_off:
                continue
            try:
                p = class_data_off
                sf, p = _uleb128(buf, p)
                inf, p = _uleb128(buf, p)
                dm, p = _uleb128(buf, p)
                vm, p = _uleb128(buf, p)
                # 跳过字段：field_idx_diff + access_flags
                for _ in range(sf + inf):
                    _v, p = _uleb128(buf, p)
                    _v, p = _uleb128(buf, p)
                total = dm + vm
                method_idx = 0
                for _ in range(total):
                    diff, p = _uleb128(buf, p)
                    method_idx += diff
                    _flags2, p = _uleb128(buf, p)
                    code_off, p = _uleb128(buf, p)
                    if code_off:
                        yield cls, method_idx, code_off
            except Exception:
                continue

    def iter_hierarchy(self):
        """yield (class_desc, [super_desc, iface_desc...])

        只读 class_def 头部，不碰指令，成本可以忽略。用途是给"混淆类名"
        补一条可判定的性质：类名被压成 K6.h，但它实现 X509TrustManager，
        仍然可以确认这是自定义证书校验实现。
        """
        buf = self.buf
        for i in range(self._cls_n):
            try:
                (class_idx, _flags, super_idx, ifaces_off, _src,
                 _anno, _data, _static) = _CLASS_DEF.unpack_from(
                    buf, self._cls_off + i * 32)
                cls = self.type_desc(class_idx)
                parents = []
                if super_idx:
                    parents.append(self.type_desc(super_idx))
                if ifaces_off:
                    n = struct.unpack_from("<I", buf, ifaces_off)[0]
                    for j in range(n):
                        t = struct.unpack_from("<H", buf, ifaces_off + 4 + j * 2)[0]
                        parents.append(self.type_desc(t))
            except Exception:
                continue
            if parents:
                yield cls, parents

    def is_trivial_body(self, code_off):
        """方法体是否"什么都不做"：指令数很少且没有任何 invoke。

        典型形态是 `public void checkServerTrusted(...) { }`——TLS 校验被放空，
        这是真正的证书校验绕过，而不是"调用了证书校验 API"。
        有 invoke 的方法即使很短（例如直接抛异常）也不按空实现算。
        """
        buf = self.buf
        insns_size = struct.unpack_from("<I", buf, code_off + 12)[0]
        if insns_size > 8:
            return False
        for kind, _val in self.instructions(code_off):
            if kind == "i":
                return False
        return True

    def instructions(self, code_off, match_ids=None, type_hits=None, field_hits=None,
                     str_ids=None):
        """遍历一个 code_item 的指令，产出 ("i"|"t"|"f"|"s", 下标)。

        * "i"：invoke 的 method_idx，只有匹配 match_ids（或 match_ids 为 None）时才产出
        * "t"：type_idx，只有落在 type_hits 里才产出
        * "f"：field_idx，只有落在 field_hits 里才产出
        * "s"：const-string 的 string_idx，只有落在 str_ids 里才产出
        """
        buf = self.buf
        try:
            insns_size = struct.unpack_from("<I", buf, code_off + 12)[0]
            start = code_off + 16
            n = insns_size * 2
            if start + n > len(buf):
                n = len(buf) - start
            if n < 6:
                return
            units = array("H")
            units.frombytes(bytes(memoryview(buf)[start:start + n]))
        except Exception:
            return
        i = 0
        total = len(units)
        while i < total:
            unit = units[i]
            if unit in (0x0100, 0x0200, 0x0300):
                # 伪指令：switch / array-data 载荷，按表头里的宽度整体跳过
                try:
                    if unit == 0x0100:          # packed-switch payload
                        i += units[i + 1] * 2 + 4
                    elif unit == 0x0200:        # sparse-switch payload
                        i += units[i + 1] * 4 + 2
                    else:                       # fill-array-data payload
                        width = units[i + 1]
                        count = units[i + 2] | (units[i + 3] << 16)
                        i += ((width * count + 1) // 2) + 4
                except Exception:
                    return
                continue
            op = unit & 0xFF
            if op in _INVOKE_OPS or op in _INVOKE_CUSTOM or op in _INVOKE_POLY:
                if i + 1 < total:
                    idx = units[i + 1]
                    if match_ids is None or idx in match_ids:
                        yield "i", idx
                i += _INSN_LEN[op]
                continue
            if str_ids and op in _CONST_STRING_OPS and i + 1 < total:
                sidx = units[i + 1]
                if sidx in str_ids:
                    yield "s", sidx
            if type_hits and op in _TYPE_REF_OPS:
                if i + 1 < total and units[i + 1] in type_hits:
                    yield "t", units[i + 1]
            elif field_hits and op in _FIELD_REF_OPS:
                if i + 1 < total and units[i + 1] in field_hits:
                    yield "f", units[i + 1]
            i += _INSN_LEN[op]

    def collect_invoked(self, code_off, out):
        """把 code_item 里所有 invoke 的 method_idx 塞进 out（不产出、不解析名字）。

        比 instructions() 少一层生成器开销：只为拿到"哪些方法真的被调用过"。
        """
        buf = self.buf
        try:
            insns_size = struct.unpack_from("<I", buf, code_off + 12)[0]
            start = code_off + 16
            n = insns_size * 2
            if start + n > len(buf):
                n = len(buf) - start
            if n < 6:
                return
            units = array("H")
            units.frombytes(bytes(memoryview(buf)[start:start + n]))
        except Exception:
            return
        i = 0
        total = len(units)
        while i < total:
            unit = units[i]
            if unit in (0x0100, 0x0200, 0x0300):
                try:
                    if unit == 0x0100:
                        i += units[i + 1] * 2 + 4
                    elif unit == 0x0200:
                        i += units[i + 1] * 4 + 2
                    else:
                        width = units[i + 1]
                        count = units[i + 2] | (units[i + 3] << 16)
                        i += ((width * count + 1) // 2) + 4
                except Exception:
                    return
                continue
            op = unit & 0xFF
            if op in _INVOKE_OPS or op in _INVOKE_CUSTOM or op in _INVOKE_POLY:
                if i + 1 < total:
                    out.add(units[i + 1])
                i += _INSN_LEN[op]
                continue
            i += _INSN_LEN[op]

    def invokes(self, code_off):
        """读一个 code_item，产出它调用的 method_ids 下标（兼容旧接口）"""
        for kind, idx in self.instructions(code_off):
            if kind == "i":
                yield idx


_LIT_RE = re.compile(r"[A-Za-z0-9_]{4,}")


def _pattern_gate(pattern):
    """取模式里最长的一段字面量，用作"先做 in 判断、再跑正则"的门槛。"""
    lits = _LIT_RE.findall(pattern)
    return (max(lits, key=len).lower() if lits else "")


class _ApiMatcher(object):
    __slots__ = ("items",)

    def __init__(self, patterns):
        self.items = []
        for pat in patterns:
            try:
                self.items.append((_pattern_gate(pat), re.compile(pat, re.IGNORECASE)))
            except re.error:
                continue

    def search(self, ref):
        low = ref.lower()
        for lit, rx in self.items:
            if lit and lit not in low:
                continue
            if rx.search(ref):
                return True
        return False


def build_call_site_index(apk_path, api_filter=None, class_filter=None,
                          api_patterns=None,
                          max_callers=25, max_targets=5000):
    """构建 被调用方法/被引用类 -> 调用方类 的索引。

    api_filter  : 已编译正则；只有命中它的被调用方法才保留（控内存）
    class_filter: 类描述符前缀序列，如 ("Landroid/provider/ContactsContract",)；
                  命中前缀的类型/字段引用会记入 ref_sites
    返回 dict：{"call_sites": {...}, "ref_sites": {...}, "class_supers": {...},
                "stats": {...}}
    class_supers 只收"父类/接口是敏感基类"的类（TLS 证书校验、WebView 客户端），
    用于给混淆类名补一条可判定的性质，条数很少，不占内存。
    """
    call_sites = {}
    ref_sites = {}
    perm_requests = {}
    perm_class_requests = {}
    # 类级累计：一个类里出现过哪些权限名、这个类里有没有 requestPermissions。
    # 很多写法是 `static final String[] PERMS = {Manifest.permission.X}` 放在
    # <clinit>，申请在别的方法里——只看方法体会漏掉，因此类级单独留一条线索。
    class_perms = {}
    class_has_req = set()
    class_supers = {}
    empty_trust_managers = []
    class_filter = tuple(class_filter or ())
    if api_patterns:
        api_filter = _ApiMatcher(api_patterns)
    stats = {"dex_files": 0, "classes": 0, "methods": 0, "invokes": 0,
             "refs": 0, "kept_targets": 0, "kept_ref_classes": 0,
             "kept_supers": 0, "empty_trust_managers": 0, "truncated": False,
             "perm_strings": 0, "perm_requests": 0}
    for _name, blob in _iter_dex(apk_path):
        try:
            dex = _Dex(blob)
        except Exception:
            continue
        stats["dex_files"] += 1
        trust_classes = set()
        try:
            for cls, parents in dex.iter_hierarchy():
                stats["classes"] += 1
                if not any(p.startswith(_SENSITIVE_BASES) for p in parents):
                    continue
                if cls not in class_supers and len(class_supers) < max_targets:
                    class_supers[cls] = parents
                if any(p.startswith("Ljavax/net/ssl/X509") for p in parents):
                    trust_classes.add(cls)
        except Exception:
            pass
        method_list = list(dex.iter_methods())
        # 空实现的证书校验：实现了 X509TrustManager，但方法体里没有任何 invoke、
        # 只有一两条指令——这就是真的"绕过校验"，不是"用了校验"。
        # 注意 R8 会连方法名一起改（checkServerTrusted -> k），所以不能按名字挑：
        # 只要这个类除构造器外的方法全是空实现，就认定为"校验被放空"。
        tm_methods = {}
        for cls, method_idx, code_off in method_list:
            if cls not in trust_classes or not code_off:
                continue
            ref = dex.method_ref(method_idx) or ""
            name = ref.split("->", 1)[-1]
            if name == "<init>":
                continue
            tm_methods.setdefault(cls, []).append(code_off)
        for cls, bodies in tm_methods.items():
            if cls in empty_trust_managers:
                continue
            try:
                if bodies and all(dex.is_trivial_body(o) for o in bodies):
                    empty_trust_managers.append(cls)
            except Exception:
                continue
        # 每个 DEX 一个"目标是否命中规则"的缓存：同一目标只跑一次匹配
        verdict = {}

        def _hit(idx):
            """返回命中的方法引用串；未命中返回空串（同一 idx 只算一次）。"""
            v = verdict.get(idx)
            if v is None:
                ref = dex.method_ref(idx)
                v = ref if (ref and api_filter.search(ref)) else ""
                verdict[idx] = v
            return v
        try:
            type_hits = dex.matching_type_ids(class_filter) if class_filter else None
            field_hits = dex.matching_field_ids(class_filter) if class_filter else None
        except Exception:
            type_hits = field_hits = None
        # 权限级证据：谁申请、申请的是哪一条。
        # perm_str 只留 android.permission.* 的字符串下标；req_ids 是
        # requestPermissions 的方法下标。两者都为空时这段完全不产生开销。
        try:
            perm_str = dex.permission_string_ids()
            req_ids = dex.request_permission_method_ids() if perm_str else set()
        except Exception:
            perm_str, req_ids = {}, set()
        stats["perm_strings"] += len(perm_str)
        for cls, method_idx, code_off in method_list:
            stats["methods"] += 1
            method_perms = set()
            has_req = False
            for kind, val in dex.instructions(code_off, None,
                                              type_hits, field_hits,
                                              str_ids=perm_str):
                if kind == "i":
                    if val in req_ids:
                        has_req = True
                    if api_filter is not None:
                        target = _hit(val)
                        if not target:
                            continue
                    else:
                        target = dex.method_ref(val)
                        if not target:
                            continue
                    stats["invokes"] += 1
                    bucket = call_sites.get(target)
                    if bucket is None:
                        if len(call_sites) >= max_targets:
                            stats["truncated"] = True
                            break
                        bucket = call_sites[target] = []
                    if cls not in bucket and len(bucket) < max_callers:
                        bucket.append(cls)
                elif kind == "s":
                    name = perm_str.get(val)
                    if name:
                        method_perms.add(name)
                else:
                    if kind == "t":
                        owner = dex.type_desc(val)
                    else:
                        owner = dex.field_class(val)
                    if not owner:
                        continue
                    stats["refs"] += 1
                    bucket = ref_sites.get(owner)
                    if bucket is None:
                        if len(ref_sites) >= max_targets:
                            stats["truncated"] = True
                            break
                        bucket = ref_sites[owner] = []
                    if cls not in bucket and len(bucket) < max_callers:
                        bucket.append(cls)
            # 同一方法体里既调了 requestPermissions、又出现了权限名：
            # 这条权重的申请点就此成立（不是"这个应用申请过某个权限"，
            # 而是"这个类申请时传入了这一条"）。
            if has_req and method_perms:
                for name in method_perms:
                    bucket = perm_requests.get(name)
                    if bucket is None:
                        if len(perm_requests) >= max_targets:
                            stats["truncated"] = True
                            break
                        bucket = perm_requests[name] = []
                    if cls not in bucket and len(bucket) < max_callers:
                        bucket.append(cls)
            if method_perms:
                class_perms.setdefault(cls, set()).update(method_perms)
            if has_req:
                class_has_req.add(cls)
    stats["kept_targets"] = len(call_sites)
    stats["kept_ref_classes"] = len(ref_sites)
    stats["kept_supers"] = len(class_supers)
    stats["empty_trust_managers"] = len(empty_trust_managers)
    stats["perm_requests"] = len(perm_requests)
    # 类级：同一个类里既申请过权限、又出现过该权限名（不要求在同一个方法）
    for _cls in class_has_req:
        for _name in class_perms.get(_cls, ()):
            perm_class_requests.setdefault(_name, []).append(_cls)
    stats["perm_class_requests"] = len(perm_class_requests)
    return {"call_sites": call_sites, "ref_sites": ref_sites,
            "perm_requests": perm_requests,
            "perm_class_requests": perm_class_requests,
            "class_supers": class_supers,
            "empty_trust_managers": empty_trust_managers[:20],
            "stats": stats}

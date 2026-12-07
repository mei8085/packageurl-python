# url-route-ambiguity.md — URL 反推 purl 的路由歧义与内部镜像规则接入分析

> 分析对象：`packageurl-python` 0.17.6（工作区 commit `c7c7b46`，分支 `task/898`）
> 依据代码：`src/packageurl/contrib/url2purl.py`、`src/packageurl/contrib/route.py`、`src/packageurl/__init__.py`、`tests/contrib/test_url2purl.py`、`tests/contrib/data/url2purl.json`
> 验证方式：所有分支行为均在本工作区以 `PYTHONPATH=src python3` 实测复现（Python 3.12.3）；`pytest tests/contrib/test_url2purl.py -q` → **265 passed**。
>
> 业务背景：供应链平台把构件来源 URL 经 `url2purl` 反推成 purl，再以 purl 为键关联漏洞通告。现在要为内部镜像追加若干地址规则；追加后同一条 URL 可能零命中，也可能同时命中内置规则与新规则。本文回答三个问题：**三种情况下调用方分别拿到什么、能否事先分辨、反推结果何时可作为组件可信来源 / 何时必须按来源不明处理。**

---

## 0. 结论速览

`url2purl(url)`（别名 `get_purl`，`url2purl.py:61`）本身只是全局路由器 `purl_router`（`url2purl.py:45`）的一层薄封装。真正的分支判定在 `Router.resolve()`（`route.py:185-209`）：它对**全部**已注册规则做整串正则匹配，按候选规则数分流，而不是"命中第一条就返回"。

| 情形 | 候选规则数 | 调用方实际拿到 | 能否事先分辨 | 关联漏洞通告的处置 |
|---|---:|---|---|---|
| **A. 一条规则都不命中** | 0 | `url2purl` 内部捕获 `NoRouteAvailable`，改走 `build_generic_purl`：① 形似完整 URL（有 scheme+netloc+path）→ `pkg:generic/<路径最后一段>?download_url=<原始URL>`；② 空串/`None`/无 scheme 的串（如 `dsf.example`）→ `None` | **能**。枚举 `purl_router.route_map` 上的 `Rule.match(url)` 可知候选数为 0；但最终是 generic purl 还是 `None`，还要看 `build_generic_purl` 的解析条件 | generic purl **不是生态坐标**，按**来源不明**处理，不得直接做精确通告关联 |
| **B. 命中规则但提不出坐标** | 1 | 路由 endpoint 内部解析失败返回 `None`（如内层严格正则不匹配、路径段数不足），`url2purl` **直接返回 `None`**，不会再走 generic 兜底 | 候选枚举只能预知"有规则认领"；提取成败只有执行 endpoint 后才知道。返回值 `None` 与情形 A② 的 `None` **完全不可区分** | 无坐标，按**来源不明**进入未解析队列 |
| **B′. 命中且返回了 purl，但坐标残缺** | 1 | 合法 `PackageURL`，但 `version=None`（GitHub 仓库根、npm 包页、无版本号的 Composer/PyPI project 页等） | 能，检查返回对象的 `purl.version is None` | 只能做包级/版本范围关联并标注版本未知；**不得**当作精确版本命中 |
| **C. 同时命中多条规则（内置 + 新增）** | ≥2 | `resolve()` 在调用任何 endpoint **之前**抛出 `MultipleRoutesDefined`（`TypeError` 子类）；`url2purl` 只捕获 `NoRouteAvailable`，因此**异常直接穿透给调用方，没有 purl、没有 first-match、没有优先级、没有合并** | **能**。同一份候选枚举在调用前即可数出 ≥2；异常消息 `"<url>" matches multiple patterns [...]` 还会列出全部冲突 pattern | 该 URL 无坐标；按**路由冲突/来源不明**处理并治理规则，严禁吞异常后任选一条 |
| **D. 注册时 pattern 字符串与已有规则完全相同** | — | `Router.append` 抛 `RouteAlreadyDefined`（`TypeError` 子类，`route.py:143-144`） | 注册期立即暴露 | 修正规则后再上线 |

三句话总结：

1. **返回值层面没有状态判别协议**：`None` 是四种成因的合并出口，多命中以异常表达，generic purl 与真实生态 purl 同属 `PackageURL`。调用方若只用 `url2purl` 的返回值，无法事先、也无法事后完整区分 A/B/C。
2. **但路由器把判定谓词公开了**：`purl_router.route_map` 里每个 `Rule` 都有 `match(string)`，用 `[r for r in route_map.values() if r.match(url)]` 可以在调用前**精确复刻** `resolve()` 的候选集合（`route.py:197`），从而把 A / B / C 三分支预先分开。
3. **purl 只是 URL 字符串的语法推断，库不对来源真实性背书**。只有"唯一规则命中 + 坐标完整 + 规则契约与主机权威一致 + URL 采集通道可信 + 镜像受治理且保留 provenance"同时成立时，反推结果才可作为组件可信坐标关联通告；其余出口（`None`、歧义异常、`generic`、缺版本的精确匹配场景、宽松 pattern 命中身份未核实的主机）一律按来源不明处理。

---

## 1. 实际调用链与路由机制（代码事实）

### 1.1 入口与全局路由器

```python
# src/packageurl/contrib/url2purl.py:45
purl_router = Router()

# url2purl.py:48-58
def url2purl(url):
    """Return a PackageURL inferred from the `url` string or None."""
    if url:
        try:
            return purl_router.process(url)
        except NoRouteAvailable:
            # If `url` does not fit in one of the existing routes,
            # we attempt to create a generic PackageURL for `url`
            return build_generic_purl(url)

get_purl = url2purl          # url2purl.py:61
```

注意两点：

- `url2purl` 硬编码使用模块级全局单例 `purl_router`，**函数签名没有 `router=` 参数**。调用方想用独立规则集，只能自己调用 `Router.process` 并复刻这 5 行兜底逻辑（见 §4）。
- `except` 只接 `NoRouteAvailable`。`MultipleRoutesDefined` 与它是**平级的两个 `TypeError` 子类**（`route.py:95-104`），不存在继承关系，所以多命中异常不会被这段捕获。

### 1.2 Rule 是"整串正则"，且匹配的是原始 URL 字符串

```python
# src/packageurl/contrib/route.py:64-86
class Rule(object):
    def __init__(self, pattern, endpoint):
        # To ensure the pattern will match entirely, we wrap the pattern
        # with start of line ^ and end of line $.
        self.pattern = pattern.lstrip("^").rstrip("$")
        self.pattern_match = re.compile("^" + self.pattern + "$").match
        ...
    def match(self, string):
        return self.pattern_match(string)
```

含义：

- 每个规则在注册时把 pattern 首尾的 `^`/`$` 剥掉再重新包成 `^...$`，所以路由匹配是**整串匹配**（pattern 内部的 `.*` 仍可跨段）。
- 匹配对象是传入的**原始字符串**，路由层**不做 `urlparse`、不提取 netloc**。因此正则里未转义的 `.` 是通配符（内置规则大量如此，例如 `"https?://repo1.maven.org/maven2/.*"`（`url2purl.py:223`）、`"https?://pypi.org/(packages|project)/.+"`（`url2purl.py:314`）），主机边界靠正则文本本身保证，而不是靠 URL 解析后的 host 相等。

### 1.3 resolve 的三分支判定

```python
# src/packageurl/contrib/route.py:185-209
def resolve(self, string):
    """
    ...
    Ambiguous resolution is not allowed in order to keep things in
    check when there are hundreds rules: if multiple routes are
    possible for a string ... a MultipleRoutesDefined TypeError is raised.
    """
    candidates = [r for r in self.route_map.values() if r.match(string)]

    if not candidates:
        raise NoRouteAvailable(string)

    if len(candidates) > 1:
        # this can happen when multiple patterns match the same string
        # we raise an exception with enough debugging information
        pats = repr([r.pattern for r in candidates])
        msg = "%(string)r matches multiple patterns %(pats)r" % locals()
        raise MultipleRoutesDefined(msg)

    return candidates[0].endpoint
```

- 候选是按 `route_map`（普通 dict，注册顺序即插入顺序，`route.py:125`）**全量枚举**的；歧义判定发生在 endpoint 调用之前，与 endpoint 能否成功提取无关。
- 多命中时**注册顺序不决定结果**：不是 first-match-wins，而是直接报错。调整新规则的 append 位置无法"压过"内置规则。
- `process()`（`route.py:171-183`）拿到唯一 endpoint 后以 `endpoint(string)` 调用；endpoint 的返回值（`PackageURL` 或 `None`，甚至其内部抛出的异常）原样穿透。

本 checkout 的全局 `purl_router` 上实测注册了 **29 个 `Rule` 对象**（一个 `@route` 装饰器可展开成多条 pattern，如 npm 4 条、maven 3 条）。

---

## 2. 三种情况的精确行为（均已实测）

### 2.1 情形 A：零规则命中 → generic 兜底或 `None`

`NoRouteAvailable` 被 `url2purl` 捕获后调用：

```python
# url2purl.py:111-123
def build_generic_purl(uri):
    parsed_uri = urlparse(uri)
    if parsed_uri.scheme and parsed_uri.netloc and parsed_uri.path:
        uri_path_segments = get_path_segments(uri)
        if uri_path_segments:
            file_name = uri_path_segments[-1]
            return PackageURL(type="generic", name=file_name,
                              qualifiers={"download_url": uri})
```

实测（新增规则之前，对一个不匹配任何内置 pattern 的内部镜像式 URL）：

```text
url2purl("https://mirror.internal.corp/maven2/com/acme/widget/1.0/widget-1.0.jar")
→ PackageURL(type='generic', name='widget-1.0.jar', ...,
             qualifiers={'download_url': 'https://mirror.internal.corp/.../widget-1.0.jar'})
→ pkg:generic/widget-1.0.jar?download_url=https://mirror.internal.corp/.../widget-1.0.jar
```

而以下输入返回 `None`，且有测试固定：

```python
# tests/contrib/test_url2purl.py:42-49
def test_get_purl_empty_string(self): self.assertEqual(None, get_purl(""))
def test_get_purl_none(self):         self.assertEqual(None, get_purl(None))
def test_get_purl_unroutable_uri(self): self.assertEqual(None, get_purl("dsf.example"))
```

`"dsf.example"` 没有 scheme/netloc，`build_generic_purl` 的条件不满足，隐式返回 `None`。

**要点**：零命中时大多数"像 URL"的字符串会得到一个 `type=generic` 的 purl。它的 `name` 只是路径最后一段——可能是真实文件名，也可能是 `download`、`index.html`、内容哈希或空语义段；唯一可靠的信息是 `download_url` qualifier 里原样回显的输入 URL。它**不属于任何生态的命名空间**，拿它去关联 npm/Maven/PyPI 通告没有坐标语义。

### 2.2 情形 B：规则命中但提不出坐标 → 直接 `None`，不兜底

外层路由 pattern 只负责"这个 URL 归我管"，真正的坐标提取在 endpoint 内部；提取失败时 endpoint 返回 `None`，`process` 原样返回，`url2purl` 也就返回 `None`——**因为没有异常，`except NoRouteAvailable` 不会触发，generic 兜底被刻意跳过**。

典型代码路径：

1. **`purl_from_pattern` 内层正则不匹配**（`url2purl.py:69-70` `if not match: return`）。Rubygems 用宽外层路由 `https?://rubygems.org/(downloads|gems)/.*`（`url2purl.py:263`）认领所有 rubygems URL，但内层严格 pattern 要求 `name-version.gem`（`url2purl.py:273-276`）：

   ```text
   url2purl("https://rubygems.org/gems/foo")
   → None        # 外层命中，内层 ^...(?P<name>.+)-(?P<version>.+)(\.gem)$ 不匹配
   ```

2. **路径段数/结构不足**。Maven endpoint 在段数 `< 3` 时直接 `return`（`url2purl.py:231-232`），文件名扩展名解析不出时也 `return`（`url2purl.py:250-251`）：

   ```text
   url2purl("https://repo1.maven.org/maven2/")          → None
   url2purl("https://repo1.maven.org/maven2/foo")        → None
   url2purl("https://registry.npmjs.org/")               → None   # build_npm_api_purl 段数<2, url2purl.py:146-147
   ```

3. 测试数据把这类结果固化为期望值：`tests/contrib/data/url2purl.json` 共 279 条，其中 **21 条期望值为 `null`**，例如：

   ```json
   "http://repo1.maven.org/maven2/": null,
   "http://repo1.maven.org/maven2/jdbm/jdbm/": null,
   "https://registry.yarnpkg.com/@invisionag": null,
   "https://npmjs.com/package/": null
   ```

内置代码注释明确说明这是**有意的认领策略**——用宽 pattern 覆盖"未成形"的 URL，正是为了阻止 generic 兜底产生误导性坐标：

> "We use a more general route pattern ... because we want to capture all rubygems download URLs, even the ones that are not completely formed. **This helps prevent url2purl from attempting to create a generic PackageURL from an invalid rubygems download URL.**"（`url2purl.py:265-269`；SourceForge 同样的说明在 `url2purl.py:406-410`）

**要点**：在库的设计里，"命中了生态路由但提取失败"比"零命中"更接近"这是某生态 URL 但坐标不全"，所以它宁可返回 `None` 也不造 generic purl。对平台而言这两种 `None` 的处置动作相同（来源不明），但**排查原因不同**，必须靠预检/日志区分（§3）。

### 2.3 情形 B′：命中且有 purl，但版本等坐标缺失

多个内置 endpoint 对"项目页/仓库根"这类 URL 返回缺版本的合法 purl，实测：

```text
url2purl("https://github.com/nexB/scancode-toolkit")
→ PackageURL(type='github', namespace='nexb', name='scancode-toolkit',
             version=None, qualifiers={}, subpath=None)
→ pkg:github/nexb/scancode-toolkit
```

同类还有：npm 包页 `https://www.npmjs.com/package/express`（`build_npm_web_purl` 在 1 段时只设 name，`url2purl.py:212-214`）、Composer 不带 `#version`（版本组可选，`url2purl.py:353`）、PyPI `/project/<name>` 无版本段（`url2purl.py:332-337`）。这类结果 `type/name` 可信为"组件标识"，但**没有版本就无法与版本化漏洞通告做精确匹配**。

另外，endpoint 内部若抛出异常（例如自定义规则构造 `PackageURL` 时 `type`/`name` 为空，`PackageURL.__new__` 会抛 `ValueError`，`src/packageurl/__init__.py:421-425`），异常同样会穿透 `url2purl`——这是"拿不到结果"的第四条异常路径，平台调用处应有兜底。

### 2.4 情形 C：多条规则同时命中 → `MultipleRoutesDefined` 直接抛出

这是追加镜像规则后最需要防的出口。实测在全局路由器上追加一条"内部 PyPI 镜像"规则（镜像复用官方 `/packages/...` 布局，且主机名满足内置宽 pattern 的形状）：

```python
from packageurl.contrib.url2purl import purl_router, url2purl

purl_router.append(
    r"https?://mirror-python\.example\.org/(packages|project)/.*",
    mirror_endpoint,   # 从镜像 URL 提取 pypi 坐标
)

u = "https://mirror-python.example.org/packages/s/setuptools/setuptools-70.0.0-py3-none-any.whl"
candidates = [r for r in purl_router.route_map.values() if r.match(u)]
# → 2 条候选：
#   1) https?://.+python.+org/(packages|project)/.*        => build_pypi_purl   (内置, url2purl.py:315)
#   2) https?://mirror-python\.example\.org/(packages|project)/.* => mirror_endpoint (新增)

url2purl(u)
# → MultipleRoutesDefined 传播到调用方：
# 'https://mirror-python.example.org/.../setuptools-70.0.0-py3-none-any.whl'
#   matches multiple patterns
#   ["'https?://.+python.+org/(packages|project)/.*'",
#    "'https?://mirror-python\\\\.example\\\\.org/(packages|project)/.*'"]
```

验证到的关键语义：

- `MultipleRoutesDefined` 是 `TypeError` 子类（`route.py:101-104`），但**不被 `url2purl` 的 `except NoRouteAvailable` 捕获**，调用 `url2purl` 的平台代码会收到异常，而不是 `None` 或某个"任选"的 purl。
- 异常在 endpoint 执行**之前**抛出，所以两条规则各自会提取出什么坐标根本不会被计算；库刻意不做裁决（`resolve` docstring："Ambiguous resolution is not allowed"，`route.py:190-194`）。
- 该异常**没有**从 `packageurl` 顶层导出（`src/packageurl/__init__.py:43` 只导入了 `NoRouteAvailable`；实测 `hasattr(packageurl, "MultipleRoutesDefined") is False`），需要 `from packageurl.contrib.route import MultipleRoutesDefined`。
- 运行时消息的 `e.args[0]` 就是全部冲突 pattern 的 repr，可直接落日志定位是哪两条规则相交。

**追加规则后真实的相交面**（内置宽 pattern 都是对原始字符串的宽松整串匹配）：

| 内置规则（`url2purl.py`） | 宽松点 | 可能与镜像规则相交的 URL 形态 |
|---|---|---|
| PyPI `https?://.+python.+org/(packages\|project)/.*`（:315） | 任意主机中含 `python` 且以 `org` 结尾、路径以 `/packages/` 或 `/project/` 开头 | 镜像主机如 `mirror-python.example.org` 复用 `/packages/...` 布局（上面的实测） |
| npm `https?://registry.npmjs.*/.*`、`https?://(www\.)?npmjs.*/package.*`（:127-130） | `npmjs.` 后 `.*` 可吃掉任意主机后缀；`.` 为通配 | 镜像主机 `registry.npmjs.internal.corp` 之类 |
| NuGet `^https?://.*nuget.org/(api/v2/)?packages?/...$`（:359） | `.*nuget.org` 形状 + 未转义点 | 主机文本以 `nuget.org` 段紧邻路径的镜像/别名 |
| SourceForge `^https?://.*sourceforge.net/projects/...`（:380、:414） | 同上 |  SourceForge 镜像/代理域名满足形状时 |
| 各生态精确主机规则（`github\.com`、`gitlab\.com`、`bitbucket\.org`、`repo1.maven.org` 等） | 多数点号未转义 | 镜像若以"同形异主机"字符串出现（正则层面），或新规则写得过宽 |

此外，**两条新规则之间**也可能相交（例如一条 `https?://mirror\.corp/.*` 大兜底加一条 `https?://mirror\.corp/pypi/.*` 细分），同样触发 C。完全相同的 pattern 字符串则在注册时就被 `RouteAlreadyDefined` 拦下（`route.py:143-144`，实测复现）。

**对平台流水线的实际后果**：该 URL 不会产出 purl。若平台用宽 `except TypeError`（歧义正好是 `TypeError`）或 `except Exception` 包裹转换并"记一条失败/给个默认值"，歧义会被静默吞掉，表面上像"无命中"；若不捕获，整批处理在该 URL 上中断。两种情况都必须在接入时显式处理。

### 2.5 调用方视角的返回值/异常对照表

| 调用方式 | 情形 A① generic | 情形 A② None | 情形 B None | 情形 B′ 缺版本 purl | 情形 C 歧义 |
|---|---|---|---|---|---|
| `url2purl(u)` 返回/抛出 | `PackageURL(type="generic",…)` | `None` | `None` | `PackageURL(version=None)` | **抛 `MultipleRoutesDefined`** |
| `url2purl(u)` 后能否仅凭结果分类 | 能（`purl.type == "generic"`） | 不能，与 B 合并 | 不能，与 A② 合并 | 能（对象 + `version is None`） | 能（捕获具体异常） |
| `purl_router.is_routable(u)` | `True` | 通常 `False`（无规则） | `True`（外层命中） | `True` | `True`（只知道≥1） |
| 候选枚举 `len(...)` | 0 | 0 | 1 | 1 | **≥2** |

---

## 3. 调用方有没有办法事先分辨？

**结论：通过 `url2purl` 的公开返回值不能；通过路由器的规则表可以在调用前精确预判路由分支。** 没有任何 API 返回"带状态的结果对象"，`None` 的重载和异常式歧义是当前设计的固有形态。

### 3.1 推荐的预检：枚举候选规则（与 `resolve` 同一谓词）

```python
from packageurl.contrib.url2purl import purl_router

def route_candidates(url, router=purl_router):
    # 与 Router.resolve 第 197 行完全相同的匹配谓词
    return [r for r in router.route_map.values() if r.match(url)]

n = len(route_candidates(url))
if n == 0:
    branch = "A: 无规则命中 -> url2purl 会走 build_generic_purl（generic purl 或 None）"
elif n == 1:
    branch = "B: 唯一规则会被执行 -> endpoint 可能返回 PackageURL 或 None"
else:
    branch = "C: url2purl 必然抛 MultipleRoutesDefined，候选 pattern = [...]"
```

实测分类结果（在追加过相交镜像规则的进程中）：

```text
mirror-python.example.org/packages/.../setuptools-....whl  → candidates=2 → AMBIGUOUS
artifacts.internal.corp/repo/widget-1.0.jar               → candidates=0 → NO_RULE (generic 兜底)
rubygems.org/gems/foo                                      → candidates=1 → SINGLE (endpoint 实测返回 None)
totally-unknown.example/x/y.tar.gz                         → candidates=0 → NO_RULE
"" / None                                                  → 不应进入匹配（url2purl 直接返回 None）
```

预检能确定**路由分支**，但有两个残余不确定性，必须执行才能消除：

- 候选 0 时，`build_generic_purl` 可能因 URL 缺少 scheme/netloc/path 而返回 `None`（A②）；
- 候选 1 时，endpoint 内部提取可能失败返回 `None`（B），或返回缺版本 purl（B′）。

要拿到确定结果，唯一办法仍是执行转换（或调用下面的结构化封装）。因此"事先分辨"的正确含义是：**在批量入库/规则上线阶段用候选枚举把 C 类冲突和 A/B 类覆盖情况扫出来**，而不是指望单次 `url2purl` 返回一个判别状态。

### 3.2 直接使用路由器 API 并分别捕获异常

不想自己复刻兜底时，可以绕过 `url2purl` 直接用 `Router`：

```python
from packageurl.contrib.route import NoRouteAvailable, MultipleRoutesDefined
from packageurl.contrib.url2purl import purl_router, build_generic_purl

try:
    purl = purl_router.process(url)          # 唯一候选 -> endpoint 结果（可能为 None）
except MultipleRoutesDefined as e:
    ...                                      # 情形 C：记录 e.args[0] 中的冲突 pattern
except NoRouteAvailable:
    purl = build_generic_purl(url)           # 情形 A：与 url2purl 内部相同的兜底
```

注意 `url2purl` 已经把 `NoRouteAvailable` 吞掉，所以**用 `url2purl` 时调用方永远看不到 `NoRouteAvailable`，只会看到 `MultipleRoutesDefined`**；两个异常都是 `TypeError` 子类，务必精确捕获 `MultipleRoutesDefined`，不要写宽 `except TypeError`——否则会把路由配置冲突当成"坏 URL"静默处理。

### 3.3 `is_routable()` 不能作为全局路由器上的预检手段（两个实测坑）

`Router.is_routable`（`route.py:211-224`）看似是现成的布尔预检，但在本项目自带的全局 `purl_router` 上实测不可用：

1. **重复命名组导致编译失败**。它把 `route_map` 的原始 pattern key 用 `|` 拼成一个大正则一次性编译（`route.py:221-222`）：

   ```python
   routables = "^(" + "|".join(pat for pat in self.route_map) + ")$"
   self._is_routable = re.compile(routables, re.UNICODE).match
   ```

   而内置/注册 pattern 大量使用同名命名组（`(?P<name>…)`、`(?P<version>…)`、`(?P<namespace>…)`，见 nuget/sourceforge/cargo/github/hackage 等规则）。Python 不允许同一正则内重复定义命名组，实测对任意 URL 调用都抛出：

   ```text
   re.error: redefinition of group name 'name' as group 10; was group 8 at position 597
   ```

   （该方法在整个 `src/` 与 `tests/` 中没有任何调用方，属于未被测试覆盖的公共方法。）

2. **结果缓存导致注册后新增的规则不可见**。`_is_routable` 在首次调用时编译并缓存（`route.py:219`），之后 `append` 新规则不会使缓存失效。实测在一个干净 Router 上：先查 `https://a.example/x` → `True` 并缓存；再 append `https?://b\.example/.*`；查 `https://b.example/y` → **`False`（陈旧缓存）**。

即便避开这两个坑，`is_routable` 也只返回"是否≥1 条命中"的布尔值，**无法发现多命中歧义**，且对 falsy 输入返回 `None`（`route.py:216-217`）。结论：预检用 §3.1 的候选枚举，不要用 `is_routable`。

### 3.4 推荐的调用方封装（已按全部出口实测）

平台侧建议把转换包成一个带状态的函数，把"拿到 purl"与"来源是否可信"分开：

```python
from dataclasses import dataclass
from typing import Optional, List
from packageurl import PackageURL
from packageurl.contrib.url2purl import purl_router, build_generic_purl

@dataclass
class SourceResolution:
    status: str            # coordinate | coordinate-versionless | generic | unresolved | ambiguous
    purl: Optional[PackageURL]
    matched_patterns: List[str]
    reason: str

def resolve_source(url, router=purl_router) -> SourceResolution:
    if not isinstance(url, str) or not url:
        return SourceResolution("unresolved", None, [], "empty or non-string input")

    candidates = [r for r in router.route_map.values() if r.match(url)]
    patterns = [r.pattern for r in candidates]

    if len(candidates) > 1:
        # 这正是 url2purl 会抛 MultipleRoutesDefined 的条件
        return SourceResolution("ambiguous", None, patterns, "multiple route patterns match")

    if not candidates:
        generic = build_generic_purl(url)
        if generic is None:
            return SourceResolution("unresolved", None, [], "no route; generic builder returned None")
        return SourceResolution("generic", generic, [], "no route; generic fallback purl")

    result = router.process(url)   # 唯一候选；endpoint 自身异常由平台错误通道处理
    if result is None:
        return SourceResolution("unresolved", None, patterns,
                                 "route matched but endpoint extraction returned None")
    if result.type == "generic":
        return SourceResolution("generic", result, patterns, "endpoint returned a generic purl")

    status = "coordinate" if result.version else "coordinate-versionless"
    return SourceResolution(status, result, patterns, "ok")
```

实测分类矩阵（摘录）：

```text
None / ""                                                        -> unresolved
"dsf.example"                                                    -> unresolved (generic 构造失败)
mirror-python.example.org/packages/.../setuptools-70...whl       -> ambiguous  (2 candidates)
rubygems.org/gems/foo                                            -> unresolved  (命中但提取 None)
mirror.internal.corp/maven2/.../widget-1.0.jar                   -> generic    (pkg:generic/...)
repo1.maven.org/maven2/.../commons-lang3-3.12.0.jar              -> coordinate (pkg:maven/...@3.12.0)
github.com/nexB/scancode-toolkit                                 -> coordinate-versionless
```

### 3.5 接入镜像规则的两种架构与必备防护

**方案一（推荐用于平台主链路）：镜像规则放独立 `Router`，合并层显式裁决。**

```python
from packageurl.contrib.route import Router
mirror_router = Router()
mirror_router.append(r"https?://pypi\.mirror\.internal\.corp/packages/.*", mirror_pypi_endpoint)
```

`url2purl` 只认全局 `purl_router`，所以平台自己的 `resolve_source` 先枚举 `mirror_router`、再枚举 `purl_router`（或把两个候选集合合并），然后按**明确的、文档化的优先级**决定：例如"镜像规则命中且坐标完整 → 用镜像映射（它代表平台受控源）；镜像未命中 → 走内置/兜底"。跨 router 仍可能对同一 URL 各给一个坐标（镜像映射 vs 内置宽松规则），因此合并层必须：

- 同时收集两侧候选并记录；两侧都产出坐标且不一致时，标记冲突并按来源不明处理（或走人工/其它证据），**不要静默取第一个**；
- 这样 `MultipleRoutesDefined` 只会在单个 router 内部出现，跨 router 歧义由你的合并策略承担、可观测、可治理。

**方案二（改动最小）：直接 `purl_router.append(...)` 注册到全局路由器。** 必须配套：

1. pattern 锚定镜像**确切主机**：正则里的点写成 `\.`（Rule 会自动加 `^$`，pattern 不必自带锚点），并使用镜像独有的路径前缀（如 `/internal-pypi/`），避免 `/packages/.*` 这种与内置宽规则同形的写法；
2. **上线前样本矩阵测试**：对每条新规则准备正例（镜像真实 URL 若干）与"相交反例"（内置规则覆盖的官方 URL、可能同形的主机 URL），用 §3.1 枚举断言每个样本的候选数恰为 1，且 `url2purl` 不抛 `MultipleRoutesDefined`；可仿照 `tests/contrib/test_url2purl.py` 的数据驱动方式把样本存成 JSON；
3. 调用处精确捕获 `MultipleRoutesDefined`，进冲突死信队列并记录 `e.args[0]`；
4. 规则注册集中在启动阶段一次完成——`purl_router` 是进程级共享状态，分散在各模块 import 时 append 会让路由集随加载顺序变化。

**实现注意（实测的递归陷阱）**：自定义 endpoint 里若想复用内置提取逻辑，不要调用 `url2purl.build_pypi_purl` 这类被 `@purl_router.route` 装饰后**模块级名字已被替换成 `decorated` 包装器**的函数（`route.py:163-167`，`@wraps` 保留了原名但行为是重新进入 `purl_router.process`）。在一条与内置规则不相交、只命中自定义规则的 URL 上，这会导致 `自定义 endpoint → 装饰包装器 → process → 又解析到自定义 Rule → 自定义 endpoint → …`，实测触发 `RecursionError: maximum recursion depth exceeded`。应直接复用 `purl_from_pattern(...)`、`get_path_segments(...)`、`build_generic_purl(...)` 等**未被装饰重绑定**的辅助函数，或把内置 endpoint 的原始函数从 `purl_router.route_map[pattern].endpoint` 取出调用。

---

## 4. 反推结果何时能当作组件的可信来源

### 4.1 代码实际提供的保证与不提供的保证

这个库对"URL → purl"提供的全部保证是：**给定字符串满足某条注册正则的整串形状，就用该规则的提取逻辑拼出一个 `PackageURL`**。其文档措辞始终是 *"a PackageURL **inferred** from the `url` string"*（`url2purl.py:49-51`；README:64 同样是 "returns a Package URL inferred from an URL"）。

它**不**提供：

- 不发起任何网络请求，不验证 URL 主机就是 `pypi.org`/`repo1.maven.org`/`github.com` 等权威主机（正则匹配原始字符串，且大量主机点号未转义、存在 `.+python.+org`、`registry.npmjs.*`、`.*nuget.org` 这类宽形状）；
- 不做 TLS 证书/域名归属/镜像授权校验，不校验构件哈希或签名，不查询 registry 确认 name/version 真实存在；
- `PackageURL` 构造只强制 `type`、`name` 非空并做百分号归一化（`__init__.py:421-460`）；生态相关的严格校验在可选的 `PackageURL.validate()`（`__init__.py:543` 起，依据 `packageurl/validate.py` 的类型定义），**`url2purl` 流程根本不调用它**；而且即便调用，校验的也是 purl 字段格式，不是 URL 来源身份。

所以一条 purl 的可信度不是库给的，而是三层证据的乘积：

1. **路由/提取确定性**：唯一候选、无异常、坐标字段完整且来自显式版本段；
2. **规则—主机契约的权威性**：内置规则对应官方生态主机的已知布局；新增镜像规则的可信度来自平台对规则的评审、对镜像的治理，而不是正则本身；
3. **URL 采集通道的可信度**：URL 来自平台受控的采集（镜像同步元数据、内部制品库、签名 SBOM/锁文件、受管清单），还是来自可被外部输入任意构造的文本。

任一层缺失，反推结果都只是"一个长得像坐标的字符串"。

### 4.2 可作为组件可信来源、用于漏洞通告关联的条件（必须同时满足）

| 闸门 | 条件 | 不满足时 |
|---|---|---|
| **G1 路由唯一** | `resolve_source` 状态为 `coordinate`/`coordinate-versionless` 且候选数=1；调用 `url2purl` 未抛 `MultipleRoutesDefined`；规则注册无重复 | 歧义/异常 → 来源不明 |
| **G2 坐标可用** | `purl.type != "generic"` 且 `purl.name` 非空；做**精确版本**通告匹配时 `purl.version` 非空，且版本来自文件名/路径中的显式版本段（wheel 文件名解析、Maven 版本目录段、tag/commit 段等），不是缺省猜测 | `generic` 或 `None` → 来源不明；`version=None` → 只能包级/范围匹配并标注版本未知 |
| **G3 契约一致** | 命中规则的 pattern 与该 URL 的真实主机（用 `urlparse(url).netloc` 核对，而非只看正则文本）和路径布局精确对应；内置宽松规则（§2.4 表）命中的 URL 必须额外确认 netloc 确为声称的官方/授权主机；自定义镜像规则已评审、主机点号已转义、路径前缀唯一且经样本矩阵验证 | 宽 pattern 命中身份未核实主机、规则与镜像真实布局未验证（可能把哈希目录/分类器当成 version）→ 来源不明 |
| **G4 通道可信** | URL 由平台受控采集通道写入，攻击者不能任意指定该字段 | 任意外部输入可影响 URL → 结果按不可信推断处理，需独立证据复核 |
| **G5 镜像治理与 provenance** | 内部镜像受控（访问控制、上游同步来源、制品哈希/完整性留存）；结果记录原始 URL、命中规则标识（内置 endpoint 名/pattern 或自定义规则名）、映射类型（官方源推断 / 镜像映射）；原始 URL 至少保留在 `qualifiers["download_url"]` 或平台自有 provenance 字段 | 镜像来源/完整性无治理、无法回溯 → 即使 purl 形状完整也只能按"待证实来源"关联 |

满足 G1–G5 后：

- 精确漏洞关联使用完整坐标 `type/namespace/name/version`（必要时带 qualifier，如 Maven `classifier`/`type`）；
- 版本缺失（B′）允许按包名聚合通告或做版本范围匹配，但关联记录必须带 `version_unknown`/`version_inferred` 标记，不得把包级命中冒充版本精确命中；
- 镜像映射得到的 purl 表示"该内部镜像所服务的那个上游构件坐标"，`download_url`（或 provenance）记录实际取件地址；二者职责不同，不要用镜像 URL 覆盖上游坐标。

### 4.3 必须按来源不明处理的情形（任一命中即触发）

1. `url2purl` 返回 `None`——无论成因是空输入、不可解析串、规则命中但提取失败（§2.2）；用 §3 的候选枚举/结构化封装补记原因，但处置上一律进未解析队列；
2. 抛出 `MultipleRoutesDefined`（情形 C）——同一 URL 存在两个（或更多）规则映射，它们可能产出**不同 type/namespace/name/version** 的 purl（例如重叠 URL 上内置 `build_pypi_purl` 与镜像 endpoint 可能分别给出带/不带 `mirror` qualifier、或提取口径不同的坐标）；在冲突裁决前没有可信坐标；
3. 返回 `type=="generic"` 的兜底 purl（情形 A①）——零生态归类，name 是末段文件名，跨生态碰撞概率高，禁止直接喂给通告匹配；
4. 精确版本关联场景下 `version is None`（B′），且没有其它版本证据（哈希、元数据）补全；
5. 命中的是**未评审或过宽**的新增镜像规则，或规则未经真实镜像样本验证（G3 失败）；
6. URL 来自不可信通道，或仅靠宽松通配 pattern 命中、`urlparse` 后的真实 netloc 不是规则声称的权威/授权主机（G3/G4 失败）；
7. 多 router/多规则合并后坐标不一致且平台无既定裁决策略。

处置动作建议：进入"来源不明"死信队列 → 保留原始 URL、候选 pattern、异常消息、采集通道 → 告警/人工复核 → 用独立证据（制品哈希、镜像/制品库元数据、SBOM、锁文件）补坐标后再关联；同时把冲突 pattern 反馈给规则负责人收紧规则。

### 4.4 本题场景的安全含义

- **路由库是解析器，不是来源认证器**。把"URL 能被某条正则解析出 purl"当成"该 URL 来自官方源"是典型的信任错位。在供应链平台里，URL 往往来自 manifest/锁文件/SBOM/爬虫，部分字段可能被构件作者或外部数据源影响；攻击者若能控制 URL 文本，就可能构造满足宽松内置规则的字符串（例如让一个非官方主机的 URL 落入 `.+python.+org/(packages|project)/.*` 或 `registry.npmjs.*` 形状），诱导平台反推出知名包的特定版本 purl，进而错误关联漏洞通告——造成假阳性噪音，或在基于通告的准入/拦截流程中制造混淆。
- **歧义必须被当作配置缺陷治理，而不是运行时二选一**。库的设计明确拒绝歧义（`route.py:190-194`）；调用方若自行 catch 后改成"取第一条/取内置/取新规则"，等于引入一套未经验证的优先级，且两条映射可能指向不同坐标，错误关联的责任在调用方。正确做法是让规则集在样本矩阵下保持每个 URL 至多一个候选。
- **追加规则是在扩大攻击面与歧义面**：每加一条镜像规则，都要同时回答"它与 29 条内置 Rule 及已有自定义规则是否相交""它的提取口径是否与镜像真实布局一致""它产出的坐标是否经过 purl 校验"。这正是本文 §3.5 矩阵测试和 §4.2 闸门的意义。

---

## 5. 给镜像规则接入的落地清单

1. **写规则**：主机部分正则点号转义（`\.`）；依赖 `Rule` 自动添加的 `^...$` 整串锚定，pattern 内不必再写首尾锚点；镜像路径加唯一前缀；一条规则对应一个明确的 URL 契约。
2. **选架构**：主链路优先独立 `Router` + 显式合并/冲突策略（§3.5 方案一）；直接挂全局则必须跑候选唯一矩阵（方案二）。
3. **包调用**：用 `resolve_source()`（§3.4）统一返回 `coordinate / coordinate-versionless / generic / unresolved / ambiguous`；只有 `coordinate` 且版本满足匹配要求的结果进入漏洞关联；其余全部进来源不明队列。
4. **精确异常处理**：`from packageurl.contrib.route import MultipleRoutesDefined`，单独捕获并记录 `e.args[0]` 的冲突 pattern；不要用宽 `TypeError`/`Exception` 吞掉。
5. **避坑**：不要用 `purl_router.is_routable` 做全局预检（当前在全局路由器上因重复命名组抛 `re.error`，且有注册后缓存陈旧问题，§3.3）；自定义 endpoint 不要经装饰后的模块级 `build_*` 名字复用内置逻辑（递归陷阱，§3.5）。
6. **可观测与治理**：记录每条 URL 的分类、候选 pattern、命中 endpoint、最终 purl、采集通道；镜像规则变更走评审并在 CI 跑样本矩阵（正例 + 相交反例）；定期对全量 URL 语料做候选枚举扫描，把 C 类冲突消灭在上线前。
7. **信任闭环**：通告关联结果携带 purl 来源标记（官方推断 / 受控镜像映射 / 来源不明）与原始 URL；镜像侧留存同步来源与制品哈希，使"镜像 purl"可回溯到真实构件。

---

## 附录 A：关键实测复现记录

环境：工作区 `/srv/fb2/mei8085/0898-packageurl-python-7-d369d48e`，`PYTHONPATH=src`，Python 3.12.3；测试 `PYTHONPATH=src pytest tests/contrib/test_url2purl.py -q` → `265 passed`。

**A.1 基础分支（stock 全局路由器）**

```text
url2purl(None)                                              → None
url2purl("")                                                → None
url2purl("dsf.example")                                     → None
url2purl("https://mirror.internal.corp/maven2/com/acme/widget/1.0/widget-1.0.jar")
                                                            → pkg:generic/widget-1.0.jar?download_url=https://mirror.internal.corp/...
url2purl("https://rubygems.org/gems/foo")                   → None            # 外层命中/内层失败
url2purl("https://repo1.maven.org/maven2/foo")              → None            # 段数不足
url2purl("https://registry.npmjs.org/")                     → None
url2purl("https://files.pythonhosted.org/packages/84/d8/.../multi_key_dict-2.0.win32.exe")
                                                            → pkg:pypi/multi-key-dict@2.0.win32
url2purl("https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar")
                                                            → pkg:maven/org.apache.commons/commons-lang3@3.12.0
url2purl("https://github.com/nexB/scancode-toolkit")        → pkg:github/nexb/scancode-toolkit   (version=None)
```

**A.2 `is_routable` 在全局路由器上的失败与缓存**

```text
purl_router.is_routable("https://repo1.maven.org/maven2/a/b/c/1/c-1.jar")
  → re.error: redefinition of group name 'name' as group 10; was group 8 at position 597
干净 Router：首次 is_routable("https://a.example/x") → True；append b 规则后
is_routable("https://b.example/y") → False（陈旧缓存）
```

**A.3 追加相交镜像规则后的歧义**

```text
追加规则: https?://mirror-python\.example\.org/(packages|project)/.*
URL: https://mirror-python.example.org/packages/s/setuptools/setuptools-70.0.0-py3-none-any.whl
候选数: 2
  - https?://.+python.+org/(packages|project)/.*            => build_pypi_purl
  - https?://mirror-python\.example\.org/(packages|project)/.* => mirror_endpoint
url2purl(u) → MultipleRoutesDefined:
  '...whl' matches multiple patterns
  "['https?://.+python.+org/(packages|project)/.*', 'https?://mirror-python\\\\.example\\\\.org/(packages|project)/.*']"
issubclass(MultipleRoutesDefined, TypeError) → True
issubclass(NoRouteAvailable, TypeError)      → True
重复 append 同一 pattern → RouteAlreadyDefined
```

**A.4 递归陷阱**：自定义 endpoint 经装饰后的模块级 `build_pypi_purl` 复用逻辑、且 URL 只命中自定义规则时 → `RecursionError: maximum recursion depth exceeded`。

**A.5 测试数据**：`tests/contrib/data/url2purl.json` 279 条数据驱动用例，其中 21 条期望 `null`（路由命中但提取不出坐标的固定样本）；全局 `purl_router` 实测 29 个 `Rule`。

---

*本文所有行号对应工作区 commit `c7c7b46`；如后续升级 packageurl-python，需重新核对 `route.py` 的 `resolve`/`is_routable` 与 `url2purl.py` 的兜底逻辑是否变化。*

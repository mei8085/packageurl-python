# npm 作用域包的 purl 关联键判定

> 适用代码：本工作区 `packageurl-python`（HEAD `c7c7b46`；`CHANGELOG.rst` 顶部为 `0.18.0 (unreleased)`，`setup.cfg` 版本 `0.17.6`）。
> 结论全部来自对该检出代码的实际阅读与运行验证（Python 3.12，`PYTHONPATH=src`，`pytest tests/ -q` → **985 passed**），并对 npm Registry 做了只读核对。
> 场景：漏洞通告与内部组件清单都以 purl 记录 npm 依赖，告警平台按坐标字段把通告挂到受影响的**作用域包**上；各来源对 `@scope/name` 的写法不统一。

---

## 1. 结论速览

1. **包身份关联键应当是 `(type, scope, name)` 三元组**，对 npm 即 `("npm", <scope>, <name>)`。
   - **不含 `version`**：通告侧常只有包坐标（版本要求在 range/events 里），清单侧带具体版本；版本是键之后的区间匹配输入，不是包身份的一部分。
   - **不含 `qualifiers`、`subpath`**：`?repository_url=...`、`#lib/index.js` 不改变包身份（实测这些差异下键不变）。
2. 同一串坐标里两个 `@` 的分工靠**位置**判定，不靠字符本身：
   - 路径**开头、第一个 `/` 之前**的 `@` 是 npm **作用域前缀**，解析后落进 `namespace` 字段，字段值**保留前导 `@`**（`@angular`）；其规范写法是百分号编码的 `%40`。
   - 包名之后、**最后一个字面 `@`** 是 **name/version 分隔符**，落进 `version` 字段。
3. 本库解析能把规范编码形态 `pkg:npm/%40angular/core@16.0.0` 与未编码形态 `pkg:npm/@angular/core@16.0.0` 收敛成**完全相同的字段对象**（`namespace='@angular', name='core', version='16.0.0'`，`str()` 都规范化为前者，`==` 为 True）。但**直接拿解析字段元组当关联键仍然不够**，解析结果之外还要补四类归一（见 §5）。
4. **会导致同一包关联不上的写法**：scope 大写（库不折叠 npm namespace）、漏掉 scope 前导 `@`（`pkg:npm/angular/core`）、scope 与 name 之间的 `/` 被编码成 `%2F`（坐标被整体塞进 `name`）、`@` 被双重编码（`%2540`）、裸坐标 / 前导空白 / 大写 `PKG:` scheme（解析直接抛错）、以及键里误带 version。
5. **会把不同包连到一起的写法/做法**：
   - 本库对 npm `name` **无条件小写**，而 npm 上确实存在仅大小写不同的两个遗留包——`JSONStream` 与 `jsonstream`（已实测 Registry 是两个不同文档），小写键会把它们合并；
   - 关联键漏掉 scope、只按 name 关联（`@angular/core` 与 `@babel/core` 等同名不同域会相连）；
   - 平台自行用 `split("@")` 取固定下标切坐标，在裸坐标或多个 `@` 时错配；
   - 混用 `normalize_purl=True/False` 两条解析路径的原始字段；把 `PackageURL` 对象或其 `hash()` 直接当键（`__hash__` 派生自含版本的 canonical 串，`__eq__` 却是字段比较，语义不一致）。
6. 文末 §6 给出的参考键函数已用 **14 种写法**验证全部收敛到 `("npm","angular","core")`，同时 `@babel/core`、`express`、`@angular/cli`、`@scope/name` 保持分离。

---

## 2. 问题本质：两个 `@` 在语法上的角色冲突

purl 规范的分隔符表明确规定（`spec/docs/standard/characters-and-encoding.md:20`）：

> `'@' (at sign) is the separator between name and version`

即 `@` 在 purl 语法里**只承担 name→version 分隔符**一个角色。但 npm 作用域坐标的原生写法 `@scope/name` 中，前导 `@` 是 **scope 名称的一部分（数据）**。npm 类型定义对此有专门约定（`spec/types/npm-definition.json:12-17`，自动生成文档见 `spec/types-doc/npm-definition.md`）：

> namespace 即 npm 的 scope；**"The npm scope @ sign prefix is always percent encoded"**（scope 的 `@` 前缀始终百分号编码，这是 npm scope 早期的做法）。

因此**规范 purl 串里两个 `@` 本来不同形**：

```
pkg:npm/%40angular/core@16.0.0
        └─┬──┘       └┬┘
   scope 的 @：编码为 %40   version 分隔符：字面 @
   （解码后属于 namespace）  （语法分隔符，属于串结构）
```

而来源不遵守编码约定时，会写出 `pkg:npm/@angular/core@16.0.0`——同一串里出现两个**字面 `@`**，这时解析器必须用位置规则区分：哪个 `@` 在第一个 `/` 之前（scope 前缀），哪个在包名之后（版本分隔）。

规范测试夹具把字段契约固定了下来（`spec/tests/types/npm-test.json`）：

- parse `pkg:npm/%40angular/animation@12.3.1` → `{type:"npm", namespace:"@angular", name:"animation", version:"12.3.1"}`；
- parse 未编码形态 `pkg:npm/@babel/core#/googleapis/api/annotations/` → `namespace:"@babel", name:"core"`（无版本），roundtrip 输出 `pkg:npm/%40babel/core#googleapis/api/annotations`；
- build 输入 `{type:"npm", namespace:"@angular", name:"animation", version:"12.3.1"}` → `pkg:npm/%40angular/animation@12.3.1`。

即：**字段层面 `namespace` 存的是解码后、带前导 `@` 的 scope**；编码只是串层面的表示。

---

## 3. 解析侧实际行为（`PackageURL.from_string`）

实现位于 `src/packageurl/__init__.py:577-675`。与 `@` 分辨直接相关的步骤如下（行号对应当前工作区）：

| 步骤 | 代码位置 | 实际行为 |
|---|---|---|
| 非空与类型检查 | `__init__.py:582-589` | 只校验 `purl.strip()` 非空，**不对整个输入做 strip**；`purl.partition(":")` 得到的 scheme 必须严格等于小写 `"pkg"`。所以**前导空白**会让 scheme 变成 `"  pkg"` 而报错；`PKG:` 大写 scheme 同样报错。 |
| 切出 type | `__init__.py:592-610` | `remainder.strip().lstrip("/")` 去掉 `pkg:` 后的斜杠；在**第一个 `/`** 处切出 type，做字符集校验后 `type_.lower()`。因此 type 本身大小写不敏感（实测 `pkg:NPM/%40angular/core@16.0.0` 解析为 `type='npm'`）。 |
| URL 拆分 | `__init__.py:614-632` | 用 `urllib.parse.urlsplit` 拆出 query（qualifiers）与 fragment（subpath）。由于前导 `/` 已被剥掉、路径段没有 `//` authority，路径中的字面 `@` 不会被当成 userinfo；`?`/`#` 之后的 `@`（如 qualifier 值里的 `%40`）不参与坐标切分。 |
| **npm scope 专属分支** | `__init__.py:634-640` | `if type_ == "npm" and path.startswith("@"): namespace, sep, path = path.partition("/")`。即：**只有路径以字面 `@` 开头时**，把第一个 `/` 之前的整段（含 `@`，如 `@angular`）判为 namespace，剩余部分（`core@16.0.0`）作为待切分路径。这就是"第一个 `@` = 作用域前缀"的位置判定。该分支是 0.10.5rc1 为修复 npm namespace 解析而加入的（`CHANGELOG.rst:223`）。 |
| **版本切分** | `__init__.py:642-645` | `remainder, sep, version = path.rpartition("@")`——在 scope 已被摘掉之后，对剩余路径取**最后一个**字面 `@` 作为 name/version 分隔；没有 `@` 时 `version=None`。这就是"最后一个 `@` = 版本分隔"的判定。 |
| 通用分段回退 | `__init__.py:647-656` | 路径不以 `@` 开头时（典型是 scope 的 `@` 被编码成 `%40`），按 `/` 分段：多于一段则**最后一段是 name，前面各段用 `/` 拼成 namespace**。所以 `%40angular/core` → 原始 namespace 片段 `%40angular`、name `core`，随后解码得到 `@angular`。 |
| 缺 name 报错 | `__init__.py:658-659` | 两种分支都没拿到 name 时抛 `ValueError: purl is missing the required name component`。 |
| 归一化 | `__init__.py:661-670` | 以 `encode=False` 调 `normalize()`：各字段用 `urllib.parse.unquote` **做一次 percent-decode**；npm 的 **name 会无条件小写**（`normalize_name` 的小写类型白名单含 `npm`，`__init__.py:194-209`）；npm 的 **namespace 不在小写白名单**（`normalize_namespace` 的白名单是 bitbucket/github/pypi/gitlab/composer/luarocks/qpkg/alpm/apk/hex，`__init__.py:139-151`），只做 `strip()` 与 `strip("/")` 和分段去空。 |

### 3.1 实测解析矩阵（本工作区代码，逐字输出摘要）

| 输入写法 | 解析结果 `(namespace, name, version)` | `str()` 再序列化 | 判定 |
|---|---|---|---|
| `pkg:npm/%40angular/core@16.0.0`（规范编码） | `('@angular','core','16.0.0')` | `pkg:npm/%40angular/core@16.0.0` | 基准 |
| `pkg:npm/@angular/core@16.0.0`（裸 `@`） | `('@angular','core','16.0.0')` | 同上 | **与基准 `==`、hash 相同，库内已收敛** |
| `pkg:npm/@angular/core`（裸@、无版本） | `('@angular','core',None)` | `pkg:npm/%40angular/core` | 与编码无版本形态收敛 |
| `pkg:npm/%40angular/core`（编码、无版本） | `('@angular','core',None)` | `pkg:npm/%40angular/core` | 同上 |
| `pkg:npm/angular/core@16.0.0`（**漏掉 scope 的 @**） | `('angular','core','16.0.0')` | `pkg:npm/angular/core@16.0.0` | 字段与基准不同：namespace 无 `@` |
| `pkg:npm/%40Angular/Core@16.0.0`（scope+name 大写） | `('@Angular','core','16.0.0')` | `pkg:npm/%40Angular/core@16.0.0` | name 被折叠；**scope 大写原样保留** |
| `pkg:npm/@Angular/Core@16.0.0`（裸@大写） | `('@Angular','core','16.0.0')` | `pkg:npm/%40Angular/core@16.0.0` | 与上一行字段相同 |
| `pkg:npm/MyPackage@1.0.0`（仅 name 大写） | `(None,'mypackage','1.0.0')` | `pkg:npm/mypackage@1.0.0` | name 在解析期即被小写 |
| `pkg:npm/%2540angular/core@16.0.0`（**@ 双重编码**） | `('%40angular','core','16.0.0')` | `pkg:npm/%2540angular/core@16.0.0` | 只解一层，namespace 残留字面 `%40` |
| `pkg:npm/%40angular%2Fcore@16.0.0`（**@ 和 `/` 都编码**） | `(None,'@angular/core','16.0.0')` | `pkg:npm/%40angular/core@16.0.0` | 斜杠不是分隔符，整串解码后进了 **name**；但再序列化恰好回到规范串 |
| `pkg:npm/@angular%2Fcore@16.0.0`（裸@、斜杠编码） | — | — | **ValueError：missing required name**（npm 分支把 `@angular%2Fcore@16.0.0` 整段当 namespace，剩余 path 为空） |
| `pkg:npm/@scope/name@1.0.0@2.0.0`（name 后两个 `@`） | `('@scope','name@1.0.0','2.0.0')` | `pkg:npm/%40scope/name%401.0.0@2.0.0` | 最后一个 `@` 切版本，**前一个 `@` 连同 `1.0.0` 被吞进 name** |
| `pkg:npm/@scope/name@`（空版本） | `('@scope','name',None)` | `pkg:npm/%40scope/name` | 空版本被归一为 None |
| `pkg:npm/@scope`（只有 scope） | — | — | ValueError：缺 name |
| `pkg:npm/@scope/name/extra@1.0.0`（scope 后多段） | — | — | ValueError：缺 name（npm 坐标只允许 scope/name 两段） |
| `pkg:npm/%40scope/a/b/name@1.0.0`（编码@、多斜杠段） | `('@scope/a/b','name','1.0.0')` | 原样 | 通用回退把多段拼进 namespace（非合法 npm 坐标，库容忍） |
| `"  pkg:npm/@angular/core@16.0.0"`（前导空白） | — | — | ValueError：scheme 不是 `pkg` |
| `pkg:npm/@angular/core@16.0.0 ` / 尾部 `\t` | `('@angular','core','16.0.0')` | 规范串 | 尾部空白被 `normalize_version` 的 `.strip()` 容忍 |
| `PKG:NPM/%40angular/core@16.0.0`（大写 scheme） | — | — | ValueError：缺 `"pkg"` scheme |
| `@angular/core@16.0.0`、`@angular/core`、`angular/core@16.0.0`（**裸坐标**） | — | — | ValueError：缺 `pkg` scheme |
| `pkg:npm/@babel/core@7.24.0#lib/index.js` | `('@babel','core','7.24.0')`，`subpath='lib/index.js'` | 同规范 | subpath 不影响坐标字段 |
| `pkg:npm/@angular/core@16.0.0?vcs_url=git://x/repo.git%40abc` | qualifier 解码为 `vcs_url='git://x/repo.git@abc'` | 重新编码 | qualifier 内的 `@` 与坐标切分互不干扰 |

### 3.2 对象相等性 / hash 的陷阱

`PackageURL` 是 namedtuple 子类（`__init__.py:394-396`）：`__eq__` 按六个字段比较，而 `__hash__` 被显式定义为 `hash(self.to_string())`（`__init__.py:487-488`）——**hash 派生自含 version 的 canonical 字符串**。实测对上面五行典型对象：

- 规范编码对象 `a` 与裸 `@` 对象 `b`：`a == b` 为 True，hash 相同（库内正确收敛）；
- 大写 scope 对象 `c`：与 `a` 字段不等、hash 也不同；
- `%2F` crammed 对象 `d`（`namespace=None, name='@angular/core'`）：与 `a` **`==` 为 False，但 `hash(a)==hash(d)` 且 `str(a)==str(d)`**；
- 漏 `@` 对象 `e`（`namespace='angular'`）：与 `a` 既不等、hash 也不同。

把这 5 个对象放进一个 `set`，结果大小是 **4**（`a`/`b` 按字段相等去重，`d` 虽 hash 相同但 eq 为 False 仍保留）。**所以平台不能直接用 `PackageURL` 对象或 `hash(p)` 做跨来源关联键**，必须自定义稳定的元组键。

### 3.3 校验器的立场

`src/packageurl/validate.py:580-591` 的 npm 类型定义声明 `namespace_case_sensitive=False`、`name_case_sensitive=False`、`version_case_sensitive=True`；`BasePurlType._validate_namespace/_validate_name`（`validate.py:112-165`）对未小写的字段发 WARNING。实测：

- 对默认 `from_string` 得到的对象调 `validate()`：`pkg:npm/@Angular/Core@16.0.0` 得到 `warning: Namespace is not lowercased for purl type: 'npm'`（name 已在解析期折叠，不再告警）；
- `PackageURL.validate_string(s, strict=True)` 走 `from_string(..., normalize_purl=False)` 保留原始大小写，会同时报 namespace 和 name 大写；`strict=False`（默认）用归一化后的对象校验，大写 name 不再告警。规范夹具 `spec/tests/types/npm-test.json` 中两条大写 name 用例分别对应 harness 的 `base→strict=True`（期望告警）与 `advanced→strict=False`（期望无消息），映射逻辑见 `tests/test_purl_spec.py:177-187`。

这说明：**库的解析/构造管线对 npm scope 大小写是"保留 + 校验告警"，而不是自动折叠**；大小写归一必须由关联层承担。

---

## 4. 构造侧实际行为（`PackageURL(...)` 与 `to_string()`）

构造路径有两层归一，必须与解析侧对照理解：

1. `PackageURL.__new__` 默认 `normalize_purl=True`，调用 `normalize(..., encode=None)`（`__init__.py:452-460`）。`encode=None` 时 quoter 是恒等函数（`get_quoter`，`__init__.py:109-118`）——**不做 percent-decode 也不做 percent-encode**，但仍执行类型规则：npm name 小写、各字段 strip、qualifiers 排序校验等。
2. `to_string()` 默认 `encode=True`，再次调用 `normalize(..., encode=True)`（`__init__.py:506-518`）。编码用模块级 `quote()`（`__init__.py:77-87`），其底层是 `urllib.parse.quote(s_bytes)`，**`safe` 取默认值 `'/'`**：
   - `@` 不在保留/安全集合 → 编码为 `%40`；
   - `/` 是 safe 字符 → 原样保留（所以 namespace 多段与 namespace/name 之间的斜杠不被编码）；
   - `%` 会被编码为 `%25`（已编码字符串再构造会双重编码）；
   - `:` 被特意从 `%3A` 还原（`__init__.py:86`）。
3. 串拼装（`__init__.py:520-541`）：`pkg:<type>/` + `namespace + "/"`（若有）+ `name` + 字面 `"@" + version`（若有）+ `"?..."` + `"#..."`。**版本分隔 `@` 是拼装时直接追加的字面结构符，不经过 `quote`**；namespace 里的 scope `@` 则作为数据被编码。

实测构造矩阵：

| 构造入参（字段契约是**解码后的值**） | 存储字段 | `str()` 输出 | 再解析 |
|---|---|---|---|
| `namespace="@angular", name="core", version="16.0.0"` | `@angular / core` | `pkg:npm/%40angular/core@16.0.0` | 回到 `@angular/core/16.0.0`（规范 build 夹具） |
| `namespace="angular", name="core"`（**漏写 @**） | `angular / core` | `pkg:npm/angular/core@16.0.0` | `namespace='angular'`——构造侧**不会替你补 scope 的 @**，产出的是另一种字段身份 |
| `namespace="@Angular", name="Core"` | `@Angular / core`（name 被折叠） | `pkg:npm/%40Angular/core@16.0.0` | scope 大写被原样编码进规范串 |
| `namespace="%40angular"`（把**编码串**当字段） | `%40angular` | `pkg:npm/%2540angular/core@16.0.0` | `namespace='%40angular'`——**双重编码不会被还原** |
| `name="@angular/core"`（把整个坐标塞进 name） | `name='@angular/core'` | `pkg:npm/%40angular/core@16.0.0` | 再解析得到正确的 `namespace='@angular', name='core'`（quote 把数据 `@` 编码、把 `/` 留作分隔，意外修复布局） |
| `normalize_purl=False` 传 `namespace="@Angular", name="Core"` | 原始大小写保留 | `pkg:npm/%40Angular/core@1.0.0`（`to_string` 仍会小写 name 并编码） | 默认解析后 `@Angular / core` |

另外，`contrib/url2purl.py` 的 npm URL 路由与同一字段契约一致：Registry API 路径 `/@scope/name[/version]` 用 `segments[0]`（即 `@scope`）作为 namespace（`url2purl.py:142-158`），npm 网页路径 `/@scope/name/v/version` 同理（`url2purl.py:186-219`），下载 tarball 路径 `/-/...` 另有文件名反解（`url2purl.py:161-183`）。若平台还会把 npm 网页/Registry URL 转成 purl 入库，这些入口产出的 namespace 同样带前导 `@`，可纳入同一归一管线。

**构造侧给关联设计的启示**：字段的权威形态是"解码后的组件值"（scope 带 `@`）；任何来源若拿着 `%40...` 编码串直接填 `namespace`，或漏填 `@`，`to_string()` 都会忠实地产出不统一的 purl，构造本身不做跨写法对齐——对齐只能在关联键层做。

---

## 5. 关联键应该用哪些字段，以及解析结果之外的归一

### 5.1 字段选择

- **包级关联键**：`(type, scope_key, name_key)`。
  - `type` 保留并归一为小写 `"npm"`——在多生态共用的告警平台里它是生态判别字段，即使当前只处理 npm 也应进键；
  - `scope_key`：npm scope 的**名称本体**（去掉语法前导 `@`、解码、小写）；无 scope 的普通包用空串 `""`；
  - `name_key`：npm 包名（解码、小写）。
- **不进键**：`version`（改为键命中后做 semver / purl version-range 匹配；npm version 规范声明大小写敏感，不要折叠）、`qualifiers`、`subpath`。
- 建议落库时同时保留：原始坐标串、`PackageURL.to_string()` 的 canonical purl、解析出的原始 `namespace/name/version`、归一后的键列、解析错误与 `validate()` 消息，便于审计与回溯。

为什么键里把 scope 的 `@` 去掉而不是保留？库的字段契约让规范/裸 `@` 两种写法在解析后都得到**带 `@`** 的 namespace，所以"保留 `@`"对这两种主流写法已经够用；但来源中还存在**漏掉 `@`** 的 `pkg:npm/angular/core`（解析为 `namespace='angular'`）以及裸坐标 `angular/core`。在键这一层统一"去一个前导 `@` + 小写"，可以把"`@` 是语法前缀还是缺失"的差异消掉。npm 坐标语法中 scope 必须以 `@` 开头，`angular/core` 这种形态不是一个独立的合法 npm 包，而是 `@angular/core` 的丢前缀写法，因此在 npm 域内这样归并不会把两个真实包合并（§7 的遗留大小写问题是另一回事）。若平台坚持键与库字段一一对应，也可以保留 `@`，但必须在入库归一阶段把漏 `@` 的 namespace 补成 `@scope`——两条路线选一条并全链路统一即可，**不能一边保留 `@` 一边不补**。

### 5.2 参考实现（已在本工作区实测通过）

```python
from urllib.parse import unquote
from packageurl import PackageURL


def npm_identity_key(raw: str) -> tuple[str, str, str]:
    """
    把任意来源的 npm 坐标（purl 串或裸 npm 坐标）归一为包身份键。
    返回 (type, scope, name)：scope/name 均已 percent-decode、小写；
    scope 去掉唯一的语法前导 '@'；version/qualifiers/subpath 不参与。
    """
    s = (raw or "").strip()                 # 消掉首尾空白（前导空白会让 from_string 报错）
    if not s:
        raise ValueError("empty npm coordinate")

    if not s.startswith("pkg:"):
        # 裸坐标（@scope/name@version 或 name@version）：补 purl 前缀，
        # 复用库的位置规则区分两个 '@'（首 @=scope，末 @=version）。
        s = "pkg:npm/" + s

    p = PackageURL.from_string(s)            # 默认归一：解一层百分号编码；npm name 转小写
    ns = unquote(p.namespace) if p.namespace else ""
    name = unquote(p.name) if p.name else ""

    # 修复 '%40scope%2Fname' 这类“scope/name 之间的斜杠也被编码”导致的
    # 解析错位：整段 '@scope/name' 可能被放进 name，而 namespace 为空。
    if "/" in name and not ns:
        head, _, tail = name.rpartition("/")
        ns, name = head, tail

    scope = ns.strip()
    if scope.startswith("@"):
        scope = scope[1:]                    # '@' 是 npm scope 语法前缀，不进身份键
    return ("npm", scope.strip().lower(), name.strip().lower())
```

要点说明：

1. **`strip()` 必须在解析前**：`from_string` 不整体去空白，前导空白/大写 scheme 会直接抛错；尾部空白虽被版本归一容忍，统一 strip 更稳。
2. **为什么对字段再 `unquote` 一次**：`from_string` 默认只做一层 percent-decode。正常形态字段里已无 `%`，再解一次幂等；双重编码 `%2540` 解析后是字面 `%40angular`，再解一次才回到 `@angular`。若数据中出现更多层编码，可把 `unquote` 换成"含 `%` 就循环解码到稳定"的辅助函数——npm 合法 scope/name 字符集（`a-z0-9-_.` 与 `@/`）本就不含 `%`，循环解码在该管线内安全。
3. **scope 小写是关联层的职责**：库不折叠 npm namespace（§3.3），但 npm 类型定义声明 `namespace_case_sensitive=false`，校验器也对大写 scope 发 WARNING；Registry 实测 `@Angular/core` 返回 404、`@angular/core` 返回 200，当前不存在大写 scope 的真实包，折叠安全。
4. **crammed name 修复**也可以用"canonical 重解析"替代：`p2 = PackageURL.from_string(str(p))` 会把 §3.1 中 `%2F` 错位对象的 `str()`（恰为规范串）重新解析成正确字段；但它**不能**修复 scope 大小写与双重编码，所以显式归一仍是必需的。
5. **解析失败要分流而不是静默丢弃或猜测**：对 `ValueError`（裸坐标已由前缀兜底；剩余如多 `@` 污染、缺 name、畸形 scheme）记录原始串并进异常队列，配合 `validate()` 消息做监控。

### 5.3 实测收敛效果

对 14 种同一包的不同写法调用上述函数，全部得到 `("npm", "angular", "core")`：

```
pkg:npm/%40angular/core@16.0.0            pkg:npm/@angular/core@16.0.0
pkg:npm/@angular/core                     pkg:npm/%40angular/core
pkg:npm/%40Angular/Core@16.0.0            pkg:npm/@Angular/Core@16.0.0
pkg:npm/angular/core@16.0.0                pkg:npm/%40angular%2Fcore@16.0.0
pkg:npm/%2540angular/core@16.0.0          "  pkg:npm/@angular/core@16.0.0  "
pkg:NPM/%40angular/core@16.0.0           @angular/core@16.0.0
@angular/core                             angular/core@16.0.0
```

对照身份保持分离：

| 输入 | 键 |
|---|---|
| `pkg:npm/%40babel/core@7.24.0` | `("npm","babel","core")` |
| `pkg:npm/express@4.18.2` | `("npm","","express")` |
| `pkg:npm/%40angular/cli@17.0.0` | `("npm","angular","cli")` |
| `pkg:npm/@scope/name@1.0.0` | `("npm","scope","name")` |
| 同包不同版本 / 带 qualifier / 带 subpath | 键均为 `("npm","angular","core")` |

---

## 6. 哪些写法会让同一个包关联不上（假阴性清单）

下表用一个 12 条记录的混合来源表对比三种键策略：**K1** 直接用 `from_string` 的原始字段元组 `(type, namespace, name)`；**K2** 取 canonical 串在第一个字面 `@` 前的部分；**K3** 即 §5.2 的推荐键。

| 记录（来源/写法） | K1 原始字段键 | K2 canonical 去版本 | K3 推荐键 |
|---|---|---|---|
| 通告 `pkg:npm/%40angular/core@16.0.0` | `('npm','@angular','core')` | `pkg:npm/%40angular/core` | `('npm','angular','core')` |
| 通告 `pkg:npm/@angular/core`（无版本、裸@） | `('npm','@angular','core')` | `pkg:npm/%40angular/core` | `('npm','angular','core')` |
| 清单 `pkg:npm/@angular/core@16.1.0` | `('npm','@angular','core')` | `pkg:npm/%40angular/core` | `('npm','angular','core')` |
| 扫描 `pkg:npm/%40Angular/Core@16.2.0`（大写 scope） | `('npm','@Angular','core')` ❌ | `pkg:npm/%40Angular/core` ❌ | `('npm','angular','core')` ✅ |
| CSV 导出 `pkg:npm/angular/core@16.0.0`（漏 @） | `('npm','angular','core')` ❌ | `pkg:npm/angular/core` ❌ | `('npm','angular','core')` ✅ |
| 异常编码 `pkg:npm/%40angular%2Fcore@16.0.0` | `('npm',None,'@angular/core')` ❌ | `pkg:npm/%40angular/core` ✅* | `('npm','angular','core')` ✅ |
| 裸坐标 `@angular/core@16.0.0` | **解析失败** ❌ | **解析失败** ❌ | `('npm','angular','core')` ✅ |
| 双重编码 `pkg:npm/%2540angular/core@16.0.0` | `('npm','%40angular','core')` ❌ | `pkg:npm/%2540angular/core` ❌ | `('npm','angular','core')` ✅（二次解码） |
| 对照 `pkg:npm/%40babel/core@7.24.0` | `('npm','@babel','core')` | `pkg:npm/%40babel/core` | `('npm','babel','core')` |
| 对照 `pkg:npm/express@4.18.2` | `('npm',None,'express')` | `pkg:npm/express` | `('npm','','express')` |

\* K2 对 crammed 形态恰好收敛，是因为该对象的 `str()` 已 canonical 化；但 K2 仍受大小写、双重编码、版本切分位置影响，且本质上把"版本分隔"和"scope 编码"混在字符串层面处理，不建议作为关联键。

按根因归类的假阴性：

1. **scope 大小写不一致**：库只折叠 name、保留 namespace 大小写。`@Angular` 与 `@angular` 的字段键不等 → 必须在键层 `scope.lower()`。
2. **scope 前缀 `@` 缺失**：`pkg:npm/angular/core` 被解析为 namespace=`angular`（无 `@`），与 `@angular` 字段不同 → 键层统一去 `@`（或入库时补 `@`）。
3. **编码层不一致**：`%40`（单层，库解码后收敛）、裸 `@`（库专属分支收敛）、`%2540`（双层，库只解一层）、`%2F` 替代 scope/name 间斜杠（字段错位）→ 需要统一的解码次数与错位修复。
4. **整条解析失败被丢弃**：裸坐标（无 `pkg:` scheme）、前导空白、大写 `PKG` scheme、多 `@` 畸形、缺 name → `from_string` 抛 `ValueError`。若平台捕获后只记日志不入库，这些通告/清单记录就永久挂不上；需要预处理 + 死信队列。
5. **键误带 version**：通告无版本/带 range、清单带具体版本，若用 `(type, namespace, name, version)` 或直接用 purl 字符串/`hash(p)` 做键，同一包的所有版本记录互不可见。关联键必须在包粒度，版本另做匹配。
6. **平台自创切分规则**：对 `@angular/core@16.0.0` 执行 `"@".split()` 得到 `['', 'angular/core', '16.0.0']`，若取 `parts[1]` 当 scope/name 再切，会丢掉 `@` 前缀并可能与漏 `@` 形态错位；对 `@scope/name@1.0.0@2.0.0` 取"第一个 `@` 之后到第二个 `@`"会把 `1.0.0` 之类卷进 name。必须遵循与库一致的位置规则：**开头且在第一个 `/` 前的 `@` 是 scope 标记；name 之后最后一个 `@` 是版本分隔**。

---

## 7. 哪些写法会把不同的包连到一起（假阳性 / 错误挂载清单）

### 7.1 真实存在的大小写碰撞：`JSONStream` vs `jsonstream`（已用 Registry 证实）

本库 `normalize_name` 对 npm 无条件小写（`__init__.py:202-209`），所以：

```
pkg:npm/JSONStream@1.3.5  ->  PackageURL(namespace=None, name='jsonstream', version='1.3.5')
pkg:npm/jsonstream@1.0.3  ->  PackageURL(namespace=None, name='jsonstream', version='1.0.3')
```

两者在 K1/K3 下都得到同一个键 `("npm","","jsonstream")`，会被挂到同一条包记录上。但 npm Registry 上它们是**两个不同的包文档**（2026-12-07 只读核对）：

- `https://registry.npmjs.org/JSONStream` → HTTP 200，`"_id":"JSONStream"`、`"name":"JSONStream"`、`"_rev":"225-..."`，`dist-tags.latest = "1.3.5"`（dominictarr 的知名 JSON 流解析库）；
- `https://registry.npmjs.org/jsonstream` → HTTP 200，`"name":"jsonstream"`、`"_rev":"16-..."`，`time.created = 2013-06-11`，版本仅 `0.0.1 / 1.0.0 / 1.0.3` 等，maintainers 与 `_id` 均不同。

这正是 npm 类型定义备注的历史遗留：*"The npm name used to be case sensitive in the early days for some old packages"*（`spec/types/npm-definition.json:18-22`），规范虽把 npm name 标为 `case_sensitive: false` 并要求 canonical 小写（新包按 package.json 规范不得含大写），但小写折叠对极少数遗留包并非无损。

**处置建议**：包级关联仍以小写键为主（否则 §6 的主流写法全部无法收敛），但要：

- 保留原始坐标与原始大小写，新增 `name_raw` / `scope_raw` 列；
- 对**原始字段含大写字母**的 npm 记录打 `case-sensitive-legacy` 标记；自动挂载高风险通告（尤其是针对这些遗留包的 CVE）前，用 Registry 元数据核对或走人工确认；
- 若平台要求严格无损，可对这类记录使用 `from_string(s, normalize_purl=False)`（实测它保留 `name='JSONStream'`、`namespace='%40Angular'` 等原始片段）构建**大小写敏感的辅助键**，与小写键并行、按来源可信度选择。

scope 方向的大小写碰撞当前无真实实例（`@Angular/core` 在 Registry 为 404），按规范折叠即可，但同一套"保留 raw + 大写标记"机制也能覆盖未来的边界情况。

### 7.2 键里漏掉 scope：同名不同域相连

`@angular/core` 与 `@babel/core` 的包名都是 `core`；若关联键退化为 `("npm", name)` 或用 purl 末尾段/子串匹配，会把两个不同作用域的包连到一起（告警可能被挂到错误组织的包上）。scope 必须是键的一等组成部分。同理，`@angular/core` 与 `@angular/cli` 同名域不同包名，name 也不能省。

### 7.3 过度归一化把"数据 `@`"当"分隔 `@`"消除

- 对整串做无差别 `.replace("@","")` / 全局 lower 后再切分，会同时抹掉 scope 前缀与版本分隔，`@scope/name@1.0.0` 变成 `scope/name1.0.0` 之类无法还原的串；
- 把 `namespace` 的 `@` 用 `lstrip("@")`（剥所有前导 `@`）或对 `name` 也做去 `@` 处理，会在 `@@scope` 等畸形输入上产生意外归并；参考实现只对 namespace **精确去除一个前导 `@`**，且先按语法角色切分、再对字段归一；
- 多重 percent-decode 到"无 `%`"在 npm 域内安全（合法字符集不含 `%`），但不要把同一套激进解码用于 version/qualifier（version 可能含 `%2B` 等编码、qualifier 值可能是 URL）。

### 7.4 两条解析路径的字段混键

默认 `from_string`（`normalize_purl=True`）产出"解码一层 + name 小写"的字段；`from_string(..., normalize_purl=False)` 产出"保留编码与大小写"的原始片段（实测 `pkg:npm/%40Angular/Core@16.0.0` → `namespace='%40Angular', name='Core'`）。若通告侧用默认解析、清单侧用 raw 解析，再各自做一半归一，会同时产生漏配与在错误层面"碰巧相等"的风险。全平台应统一走 §5.2 一条归一管线；确需 raw 字段时作为附加列，不进入主关联键。

### 7.5 用对象相等性 / hash 做键

如 §3.2 实测：`PackageURL` 的 `__eq__` 是字段比较、`__hash__` 是含版本 canonical 串的哈希。直接把 `PackageURL` 放入 `set`/`dict` 或把 `hash(p)` 写入关联列，会出现"同串不同字段布局 hash 相同但不相等""跨版本 hash 不同"等与关联语义不一致的行为。关联键一律使用 §5 的字符串元组（或其哈希列由该元组确定性生成）。

### 7.6 版本维度的误挂（键之外但需明确）

键只解决"是不是同一个包"；"通告影响哪个版本"必须用版本区间匹配（purl 自带 `VERSION-RANGE-SPEC` 与 semver 语义）。不要把通告里的 range 字符串（如 `>=16.0.0 <17.0.0`）当作版本字段做相等连接，也不要因为清单版本落在区间外就判定包不关联——包级关联成立后再做版本命中判定。

---

## 8. 建议的入库与关联管线

1. **接入与预处理**：接收 purl 字符串（必要时兼容裸 npm 坐标、Registry/npmjs URL——后者可先经 `packageurl.contrib.url2purl` 转 purl）；`strip()`；拒绝非字符串/空值。
2. **统一解析**：`PackageURL.from_string(s)`（默认归一）；捕获 `ValueError`，原始串进异常队列并计数、告警。
3. **生成身份键**：`npm_identity_key(s)`（§5.2）→ `(type, scope_key, name_key)`；同时保存 canonical purl `p.to_string()` 与 raw 字段。
4. **质量校验**：对每条记录跑 `p.validate()`（或 `validate_string(s, strict=True)`）收集消息；对多 `@` 污染（解析出的 name 含 `@`）、name/scope 含大写、`%` 残留、namespace 含 `/` 等情况打标。
5. **关联**：通告表与组件清单表在 `(type, scope_key, name_key)` 上做包级 join；命中后再用版本/range 判定具体受影响版本。
6. **遗留大小写防护**：raw 坐标含大写的记录进入 `case-sensitive-legacy` 复核流（必要时查 Registry 区分 `JSONStream`/`jsonstream` 这类并存包）。
7. **回归测试**：把 §3.1 矩阵与 §5.3 的 14 种收敛写法、4 个对照身份固化为关联键的单元测试（本仓库 `spec/tests/types/npm-test.json` 已是解析/构造契约的上游夹具，可直接复用其数据）。

---

## 9. 验证依据与复现

- 代码阅读：`src/packageurl/__init__.py`（解析 577-675、构造/归一 77-391、`to_string` 506-541、hash 487-488）、`src/packageurl/validate.py:580-591` 与 `112-165`、`src/packageurl/contrib/url2purl.py:142-219`。
- 规范依据：`spec/types/npm-definition.json`（scope `@` 始终编码、大小写声明与遗留说明、示例）、`spec/tests/types/npm-test.json`（字段契约与 roundtrip）、`spec/docs/standard/characters-and-encoding.md`（`@` 为 name/version 分隔符、编码与大小写折叠规则）、`tests/test_purl_spec.py:147-187`（夹具执行与 strict 映射）。
- 运行验证：在仓库根目录执行 `PYTHONPATH=src python3 -m pytest tests/ -q` → `985 passed`；§3.1/§5.3 的矩阵由实际调用 `PackageURL.from_string` / `PackageURL(...)` / `to_string()` 输出整理，关键结果均在文中给出。
- 外部核对（只读）：`https://registry.npmjs.org/JSONStream` 与 `https://registry.npmjs.org/jsonstream` 返回不同 `name/_id/_rev` 的包文档；`https://registry.npmjs.org/@Angular%2Fcore` 为 404、`https://registry.npmjs.org/@angular%2Fcore` 为 200。

## 附：一句话给告警平台

> 用 `("npm", decode_and_lower(scope).lstrip("@"), decode_and_lower(name))` 做包级关联键，版本/qualifier/subpath 不进键；让 packageurl-python 负责按"首 `@` 定 scope、末 `@` 定版本"解析和 canonical 编码，平台再补"二次解码、scope 小写、去前导 @、修复 `%2F` 错位、失败分流"五步归一；对大写遗留包保留大小写敏感复核，避免把 `JSONStream` 和 `jsonstream` 这样的真实不同包连到一起。

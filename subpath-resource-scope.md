# purl subpath 的资源定位范围分析

漏洞扫描把命中位置记成 `pkg:type/ns/name@version#subpath`，下游用 subpath 判断
命中的是整个包还是包内某个文件，并把 subpath 接到解包目录下打开文件。本文分析
packageurl-python 对"不干净"subpath（空段、`.`、`..`、百分号编码变体）的处理，
回答四个问题：

1. 解析字段、规范化字符串、下游拼出的文件位置三者是否始终一致；
2. 哪些写法会退化成包本身；
3. `..` 被当作"回到上一级"还是直接丢弃；
4. 下游在什么条件下才能确信拼出的位置不越出包根目录。

每种退化或不一致都标注了它会把命中**错归到包本身**还是**错归到别的包内资源**
（或包外资源）。

分析基于本仓库 `src/packageurl/__init__.py`（核心逻辑在 `normalize_subpath`，
第 318–327 行），所有结论均用该代码实际运行验证。

## 核心机制：`..` 是丢弃，不是回退

`normalize_subpath` 的全部逻辑：

```python
segments = subpath_str.split("/")
segments = [quoter(s) for s in segments if s.strip() and s not in (".", "..")]
subpath_str = "/".join(segments)
return subpath_str or None
```

- 按 `/` 切段，**丢弃**空段、纯空白段、`.` 段和 `..` 段；
- 剩余段用 `/` 重新连接；全丢光则返回 `None`；
- **从不对 `..` 做"弹出上一级"的语义解析**。

这与 purl-spec 的 canonical 规则一致（spec/purl-specification.md 第 361–370 行：
"Discard empty, '.' and '..' segments"），但与 POSIX 路径解析语义不同，这是
大量不一致的根源：

| 上游写法 | POSIX 语义（上游本意） | 本库解析结果 | 错归方向 |
|---|---|---|---|
| `#a/../b` | `b`（包根下的 b） | `a/b` | **错归到别的包内资源** `a/b` |
| `#../../secret` | 包根之外两级下的 secret | `secret`（包根下） | **错归到包内资源** `secret`，且掩盖了越界意图 |
| `#a//b/./c` | `a/b/c` | `a/b/c` | 一致（空段和 `.` 的丢弃恰好等价） |

注意 `#a/../b` 一行：下游拼出的是 `<解包目录>/a/b`。如果包内恰好存在 `a/b`
这个文件，命中就被安到了一个完全不同的资源头上；如果不存在，下游打开失败，
可能按各自策略静默丢弃或上报错误——无论哪种，真正的目标 `b` 都丢了。

## 退化成包本身的写法

当一个 subpath 的所有段都是空段、`.` 或 `..` 时，`normalize_subpath` 返回
`None`，purl 对象等价于不带 subpath 的包级 purl。实测确认：

```
pkg:generic/ns/name@1.0#..        ->  subpath=None
pkg:generic/ns/name@1.0#.         ->  subpath=None
pkg:generic/ns/name@1.0#/./.      ->  subpath=None
pkg:generic/ns/name@1.0#//        ->  subpath=None
pkg:generic/ns/name@1.0#          ->  subpath=None
pkg:generic/ns/name@1.0#../../..  ->  subpath=None
```

**错归方向：错归到包本身。** 扫描器原本想指某个文件（`#../..` 甚至想指包外
的文件），规范化后命中被放大成"整个包"。下游按 subpath 是否为 None 判断粒度
时，这些全部落入"包级命中"。

此外 `PackageURL` 的相等和哈希基于 `to_string()`，实测：

```
pkg:generic/n@1#..      ==  pkg:generic/n@1        # True，哈希也相同
pkg:generic/n@1#a/../b  ==  pkg:generic/n@1#a/b    # True
```

下游若用 purl 字符串/哈希做命中去重或建索引，退化的 subpath 命中会与包级命中
**合并**，`#a/../b` 会与 `#a/b` **合并**——错归在去重阶段就被固化，事后无法
从记录中区分。

## 三者一致性：取决于走了哪条构造路径

"解析得到的字段 / 规范化输出的字符串 / 下游拼出的位置"三者是否一致，完全
取决于 purl 对象是怎么构造的。

### 路径 A：`from_string`（默认 normalize_purl=True）——一致且安全

`from_string` 会做**两轮**规范化：先 `normalize(..., encode=False)`（对每段做
percent-decode），再把结果传给构造函数做第二轮 `normalize(..., encode=None)`。
这个"双重规范化"意外地挡住了编码绕过：

- 第一轮：段 `%2e%2e` 不是字面的 `..`，通过过滤，随后被 decode 成 `..`；
- 第二轮：段现在是字面的 `..`，被丢弃。

实测 `pkg:generic/n#%2e%2e/%2e%2e/etc/passwd` → 字段 `etc/passwd`，字符串
`#etc/passwd`，拼接 `<root>/etc/passwd`——三者一致，留在包内。`%2f`（编码的
斜杠）、`%2e` 等同理被两轮处理消化。且 `from_string → to_string → from_string`
幂等，往返稳定。

**结论：只要对象来自 `from_string` 且下游不再对字段做二次 percent-decode，
三者一致，拼接不越界。**

### 路径 B：构造函数直传 subpath（normalize_purl=True）——编码形式被原样保留

构造函数只做**一轮** `encode=None`（quoter 是恒等函数）的规范化。如果调用方
把扫描器原始清单里的编码形式直接传进来：

```python
PackageURL(type="generic", name="n", subpath="%2e%2e/x")
# 字段 subpath = "%2e%2e/x"（原样保留！）
# to_string()  = "pkg:generic/n#%252e%252e/x"（% 被二次编码）
```

此时字段和字符串语义已经分裂：字符串声称 subpath 是字面量 `%2e%2e/x`，而
下游若按"purl 字段是 percent-encoded"的惯例对字段 decode 一次再拼接，就得到
`../x`——**越出包根**。错归方向：**错归到包外资源**（可能是磁盘上另一个包的
文件，命中被安到别的包头上，同时构成任意文件读取）。

### 路径 C：normalize_purl=False——字段与字符串彻底分裂，拼接直接越界

`from_string(..., normalize_purl=False)` 和 `PackageURL(..., normalize_purl=False)`
都**完全不过滤** subpath（`from_string` 在该模式下只规范化 qualifiers，见
`__init__.py` 第 671–672 行）。实测：

| 输入 subpath | 字段值 | to_string() 输出 | os.path.join 结果 |
|---|---|---|---|
| `../../etc/passwd` | `../../etc/passwd` | `#etc/passwd` | `/etc/passwd` **越界** |
| `/etc/passwd` | `/etc/passwd` | `#etc/passwd` | `/etc/passwd` **越界**（绝对路径使 join 丢弃基目录） |
| `a/../../b` | `a/../../b` | `#a/b` | `<root>/../b` **越界** |
| `//abs` | `//abs` | `#abs` | `//abs` **越界** |

同一个对象：用 `to_string()` 的下游看到 `#etc/passwd`（包内），用 `.subpath`
字段拼接的下游打开 `/etc/passwd`（包外）。**两个下游对同一命中得出不同结论**：
一个归到包内资源，一个归到包外资源。这是三种路径中最危险的分裂。

需要特别注意：`PackageURL.validate_string(purl, strict=True)` 内部正是用
`normalize_purl=False` 解析的（`__init__.py` 第 565 行），而实测它对
`pkg:generic/n#../../etc` **不报任何错误或警告**——validate 只按类型定义检查
各字段，不检查 subpath 的越界段。所以"先 validate 再拼接"不能作为防线。

### Windows 附加面：反斜杠不视为分隔符

`#..%5c..%5cwin` 解析为字段 `..\..\win`（decode 后），库里没有任何代码把 `\`
当分隔符。在 Linux 上它只是个古怪文件名；在 Windows 上 `os.path` 把 `\` 当
分隔符，`..\..\win` 就是两级回退——**路径 A 在 Windows 上也不安全**。错归
方向：包外资源。

## 下游确信不越界的条件

同时满足以下全部条件，拼出的位置才保证在包根目录内：

1. **对象必须来自 `from_string(...)`（默认 normalize_purl=True）**，或构造时
   传入的 subpath 是已解码的干净相对路径。绝不使用 `normalize_purl=False`
   的产物做拼接（该模式只适合序列化展示，且其 `to_string()` 与字段不一致，
   连展示都可能误导）。
2. **对 `.subpath` 字段直接使用，不再做第二次 percent-decode**。字段在
   路径 A 下已是解码后的最终形态；再 decode 一次会把双重编码的载荷
   （如 `%252e%252e` → `%2e%2e` → 若再 decode 则 `..`）激活。
3. **拼接后做包含性校验**，兜住平台差异和未知路径：
   ```python
   root = os.path.realpath(unpack_dir)
   target = os.path.realpath(os.path.join(root, purl.subpath))
   if os.path.commonpath((root, target)) != root:
       # 拒绝或按包级命中处理
   ```
   在 Windows 上这一步是必须的（反斜杠问题）；在 Linux 上是对未来库行为
   变化的保险。
4. **判断"包级还是文件级"时，把 subpath 为 None 视为"原始写法已不可考"**：
   `#..`、`#.`、`#//` 等都已坍缩成 None，与真正无 subpath 的包级 purl 不可
   区分，且相等性/哈希已把它们合并。若审计需要区分，必须在调用库之前留存
   原始 purl 字符串。

## 退化/不一致速查表

| 写法 | 字段结果 | 命中被错归到 |
|---|---|---|
| `#..`、`#.`、`#/./.`、`#//`、`#`、`#../..` | `None` | **包本身**（且与真包级 purl 相等、去重合并） |
| `#a/../b` | `a/b` | **别的包内资源** `a/b`（POSIX 本意是 `b`） |
| `#../../secret` | `secret` | **包内资源** `secret`（本意是包外文件，越界意图被掩盖） |
| `#%2e%2e/x`（from_string） | `x` | 无错归（双重规范化消化），但语义同样是"丢弃而非回退" |
| 构造器直传 `%2e%2e/x` | `%2e%2e/x` | 字段/字符串分裂；下游再 decode 则**错归包外资源** |
| no-normalize 下 `../../etc`、`/etc`、`//abs` | 原样保留 | 字段拼接**越出包根**（包外资源/任意文件），字符串却显示包内 |
| `#..%5c..%5cwin` | `..\..\win` | Linux 包内怪文件；Windows **越出包根** |

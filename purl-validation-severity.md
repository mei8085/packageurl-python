# PURL 校验消息与严重级别分析：SBOM 准入分流依据

基于本仓库 `src/packageurl/__init__.py` 与 `src/packageurl/validate.py` 的**实际代码行为**（并用本地运行逐条验证，`tests/test_purl_spec.py` 662 个用例全部通过）。所有结论均可在当前代码上复现，不是对 purl 规范的推测。

## 1. 校验入口与两种模式

入口有两个，行为不同，网关应固定使用前者：

| 入口 | 解析失败时 | 返回形式 |
|---|---|---|
| `PackageURL.validate_string(purl, strict=...)` | 捕获 `ValueError`，包成一条 `error` 消息返回 | 始终返回 `list[ValidationMessage]`，绝不抛异常 |
| `PackageURL.from_string(...)` | 直接抛 `ValueError` | 返回 `PackageURL` 对象 |

消息结构为 `ValidationMessage(severity, message)`，严重级别只有三种（`ValidationSeverity`，字符串枚举，**彼此没有定义大小/优先级关系**）：

- `error`
- `warning`
- `info`

两种模式的实际差别（见 `validate_string` → `from_string(normalize_purl=not strict)` → `BasePurlType.validate`）：

| | 宽松模式 `strict=False` | strict 模式 `strict=True` |
|---|---|---|
| 解析时是否规范化 | 是。type/namespace/name/version/qualifiers/subpath 全部经 `normalize()` 重写（大小写折叠、`_`→`-`、丢弃 `.`/`..` 段、剔除空值等） | 否。保留输入原样，只做 type 小写化和 qualifier 字典化 |
| 校验前再规范化 | `BasePurlType.validate` 内部**再 normalize 一次** | 不规范化，按原始字段校验 |
| qualifier 允许列表检查 | **不执行**（`_validate_qualifiers` 仅在 strict 分支调用） | 执行 |
| 大小写/命名形态类 warning | 因输入已被规范化，通常消失 | 保留原始形态，可触发 |

> 注意 spec 测试里的命名与直觉相反：`test_group == "base"` 对应 `strict=True`，`"advanced"` 对应宽松模式（见 `tests/test_purl_spec.py:181`）。

## 2. 三类记录在两种模式下的实际消息

### 第一类：标识根本构造不出来（解析期 `ValueError`）

`from_string` 抛错后，`validate_string` 统一返回**恰好一条** `error`，消息文本即 `ValueError` 文本。两种模式完全相同——strict 不改变解析期规则。

| 触发情形 | 实际消息（`error`） |
|---|---|
| 缺 `pkg` scheme | `purl is missing the required "pkg" scheme component: ...` |
| 缺 type 组件 | `purl is missing the required type component: ...` |
| 缺 name 组件（含 `pkg:pypi`、`pkg:pypi///`） | `purl is missing the required name component: ...` |
| 空串/纯空白 | `A purl string argument is required.` |
| type 含非法字符 | `purl type must be composed only of ASCII letters and numbers, period, dash and underscore: ...` |
| type 以数字开头 | `purl type cannot start with a number: ...` |
| qualifier 不是 `k=v` 形式 | `Invalid qualifier. Must be a string of key=value pairs:...` |
| qualifier key 百分号编码 | `A qualifier key cannot be percent encoded: ...` |
| qualifier key 含空格/非法字符 | `A qualifier key ... composed only of ASCII letters and numbers period, dash and underscore: ...` |
| qualifier key 以数字开头 | `A qualifier key cannot start with a number: ...` |

要点：**qualifier 的结构性错误在解析期就致命**，与模式无关，不会降级为 warning/info。

### 第二类：能解析成对象，但字段违反类型定义规则

解析成功，进入 `BasePurlType` 及各类型子类校验。同一条记录在两种模式下结果可能截然不同。

| 记录示例 | 宽松模式 | strict 模式 |
|---|---|---|
| 未知 type `pkg:zzunknown/django` | `error`：`Unexpected purl type: expected 'zzunknown'` | 同左 |
| pypi 带被禁止的 namespace `pkg:pypi/org/django` | `error`：`Namespace is prohibited ...` | 同左 |
| github 缺必需 namespace `pkg:github/django` | `error`：`Namespace is required ...` | 同左（可能再附 name 大小写 warning） |
| cpan 无 namespace 且 name 含 `-` | `error`：`Name must not contain '-' ...` | 同左 |
| cpan 有 namespace 且 name 含 `::` | `error`：`Name must not contain '::' ...` | 同左 |
| npm name 大写 `pkg:npm/MyPackage@1.0` | **`[]` 空列表**（已被折叠为 `mypackage`） | `warning`：`Name is not lowercased ...` |
| pypi name 含下划线 | **`[]`**（`_` 已被替换为 `-`） | `warning`：`Name cannot contain underscores ...` |
| github namespace/name 大写 | **`[]`**（已小写化） | 每处一条 `warning`：`... is not lowercased ...` |
| cpan namespace 小写 | **`[]`**（已转大写） | `warning`：`Namespace must be uppercase ...` |
| hackage/pypi 下划线、pub 非法字符 | **`[]`**（规范化消除） | 各一条 `warning`（类型专属规则） |
| 出现该类型不允许的 qualifier key（如 npm 的 `vcs_url`） | **`[]`**（该检查不运行） | **`info`**：`Invalid qualifiers found: ... Allowed qualifiers are: ...` |
| 一条记录同时踩 namespace 结构错误 + 大小写 + 坏 qualifier（如 `pkg:pypi/Org/Django_AllAuth@1?bad=1`） | 仅 1 条 `error`（namespace 被禁止；其余问题被规范化吸收） | **5 条消息并存：1×error + 3×warning + 1×info** |

### 第三类：完全合规

两种模式都返回空列表 `[]`（布尔语义为 `False`），例如 `pkg:pypi/django@1.11.1`、`pkg:npm/%40angular/animation@12.3.1`、`pkg:cpan/OALDERS/libwww-perl@6.76`。

## 3. 只看严重级别，能否可靠分开三类？——不能

存在两处结构性碰撞：

1. **`error` 同时覆盖第一类和第二类。**
   - 第一类（构造失败）→ 一条解析期 `error`；
   - 第二类中的结构违规（namespace required/prohibited、cpan 命名规则、未知 type）→ 同样是 `error`。
   - 仅按级别取「最高 severity = error 即退回」会把「对象合法但类型规则不符」的记录也退回，无法实现「第二类送人工复核」。

2. **宽松模式下 `[]` 同时覆盖第二类和第三类。**
   - 宽松模式先规范化再校验，大小写、下划线、CPAN 命名空间大小写等问题被静默修正，第二类记录返回空列表，与第三类合规记录无法区分（实测 `pkg:npm/MyPackage@1.0` 宽松模式即 `[]`）。
   - 也就是说：**宽松模式会把第二类的一个子集误放进「放行」桶。**

3. **单条记录可同时携带多个级别。** strict 下一条记录可同时产出 error+warning+info，不存在「一条记录一个 severity」。按单一 severity 字段分流在数据模型上就不成立；枚举本身也未定义 error > warning > info 的次序。

各信号在两种模式下对三类的区分能力：

| 分流桶 | 可靠信号 | 仅靠 severity 的问题 |
|---|---|---|
| 退回（第一类） | 解析期是否抛 `ValueError`（from_string 成败），或消息是否源自解析阶段 | error 与第二类结构违规共用 |
| 人工复核（第二类） | 解析成功 **且** 消息列表非空 | 宽松模式下部分第二类列表为空，漏分 |
| 放行（第三类） | 解析成功 **且** 消息列表为空 | 宽松模式下与被规范化掩盖的第二类碰撞 |

## 4. strict 多发现的问题，以及两种模式都看不到的问题

### 4.1 strict 独有（宽松模式因规范化/跳过检查而看不到）

1. **大小写不规范（全部为 `warning`）**
   - name 未小写（name_case_sensitive=False 的类型，如 npm、pypi、github、gem、oci 等）；
   - namespace 未小写（namespace_case_sensitive=False）；
   - CPAN namespace 未大写（专属 warning）；
   - version 未小写（version_case_sensitive=False 的定义，如 huggingface、oci——见 4.3 的实现缺口）。
2. **类型专属命名形态（`warning`）**
   - pypi/hackage name 含下划线；
   - pub name 含字母数字下划线以外字符、含空格。
3. **qualifier key 不在该类型允许列表内（`info`，strict 专属检查）**。允许列表按类型不同，如 npm 只允许 `repository_url`，pypi 允许 `file_name`/`repository_url`，rpm 允许 `repository_url`/`arch`/`epoch`。

### 4.2 两种模式都能发现（strict 并非「更全」，结构规则两者一致）

- namespace required/prohibited 违规 → `error`；
- cpan 两条命名规则（无 namespace 含 `-`、有 namespace 含 `::`）→ `error`；
- 未知 type → `error`；
- 第一类全部解析期错误 → `error`。

### 4.3 两种模式都看不到的盲区（分流规则不能假设这些会被拦截）

以下均经实测确认返回 `[]` 或被静默处理：

1. **`purl_pattern` 是死代码。** 每个类型定义类都声明了 `purl_pattern`，但全仓库没有任何校验逻辑引用它，正则匹配从不执行。
2. **非法百分号编码不报错。** `pkg:pypi/djan%zzgo` 两种模式均原样保留 `%zz` 并通过。
3. **subpath 的 `.`/`..` 段被静默丢弃。** 宽松模式在 normalize 阶段删除；strict 模式连删都不删（`#./..` 原样保留），但同样不产生任何消息。
4. **空值 qualifier 被静默丢弃。** `?key=` 因 value 为空在构造字典时被过滤，不报错、无痕迹。
5. **重复 qualifier key 后值静默覆盖前值。** `?arch=a&arch=b` 得到 `arch=b`，无冲突提示（strict 下仅当该 key 不被允许时才报 info，报的是「不允许」而非「重复」）。
6. **qualifier value 内容零校验。** `checksum=not-a-checksum` 这类格式/摘要正确性不检查；`repository_url` 是否可达、是否为 URL 均不检查。
7. **version 无任何格式规则。** 不校验语义化版本、比较约束等；case-sensitive 类型的 version 大小写两模式都不管。
8. **OCI/huggingface 的 version 小写规则存在实现缺口。** 类型定义标注 version 不区分大小写，宽松模式由 normalizer 小写化（无消息），strict 模式下 `OciTypeDefinition.version_case_sensitive` 仍为默认 `True`，`_validate_version` 不触发——即该规则在 strict 下反而漏检（实测 `pkg:oci/image@V1.2.3` strict 只报 name 的 warning，version 无消息）。
9. **构造期对象无法做 strict 校验。** `PackageURL(...)` 构造函数默认 `normalize_purl=True` 且无 strict 开关，原始大小写在对象建成前已丢失；对构造出的对象再调 `validate(strict=True)` 永远得不到大小写 warning。strict 语义只能通过 `validate_string` 走字符串入口获得。
10. **不做任何存在性/可信度核验。** type 合法即信，不验证仓库、包、namespace 是否真实存在；checksum 不与任何内容比对。

## 5. 分流规则应当依据的信号

结论：**不要用 `severity` 单字段做分流，要用「解析成败 + 消息列表是否为空 + 消息类别」三段式，并选用 strict 模式保留问题可见性。**

推荐规则（`PackageURL.validate_string(purl, strict=True)`，一次调用即可，因为它内部已包住解析异常）：

1. **退回（对应第一类）**——依据「解析期失败」信号，而不是 error 级别本身：
   - 返回的消息列表非空 **且** 消息文本命中解析期错误集合（缺 scheme/type/name、type 字符规则、qualifier 结构规则、空输入）。
   - 更稳妥的工程实现：网关侧自行先调 `from_string(purl, normalize_purl=False)`，`except ValueError` 即退回——把「构造不出来」与「构造出来但规则不符」在代码层面分开，避免靠消息字符串匹配。
2. **人工复核（对应第二类）**——解析成功 **且** 消息列表非空：
   - `error` 子集中属于类型规则的消息（namespace required/prohibited、cpan 命名、未知 type）→ 复核；
   - `warning`（大小写、命名形态）→ 复核；
   - `info`（不允许的 qualifier）→ 可按策略复核或仅记录，因为它是最低抵触信号且 strict 专属。
3. **放行（第三类）**——解析成功 **且** 消息列表为空 `[]`。

配套约束：

- **采用 strict 模式做准入。** 宽松模式会把第二类的大小写/命名形态问题规范化抹掉并返回空列表，使第二类与第三类合流；strict 是唯一能让这些问题以 warning 显形的模式。
- **不要把 error 等同于退回。** error 有两个来源：解析期（第一类，退）和类型规则期（第二类，复核）。区分来源靠解析调用的成败，而非 severity。
- **一条记录按列表聚合判定，不取单条 severity。** 列表中只要存在解析期 error → 退回；否则列表非空 → 复核；列表为空 → 放行。可把最高级别作为辅助标签，但不能作为唯一判据。
- **盲区需另行补检。** 第 4.3 节列出的问题（非法百分号编码、subpath 遍历段、重复/空 qualifier、checksum 与 URL 合法性、存在性核验等）在校验器输出中无信号，若准入策略要求覆盖，必须在网关增加独立检查，不能从 `validate_string` 的返回里推断。

### 附：判定速查（基于实测）

| 记录 | 宽松模式返回 | strict 返回 | 按推荐规则的去向 |
|---|---|---|---|
| `pypi/django@1.0`（无 scheme） | `[error]` 解析期 | `[error]` 解析期 | 退回 |
| `pkg:pypi`（无 name） | `[error]` 解析期 | `[error]` 解析期 | 退回 |
| `pkg:pypi/django?vcs_url`（qualifier 非 k=v） | `[error]` 解析期 | `[error]` 解析期 | 退回 |
| `pkg:zzunknown/django`（未知 type） | `[error]` 类型规则 | `[error]` 类型规则 | 人工复核 |
| `pkg:pypi/org/django`（禁止 namespace） | `[error]` 类型规则 | `[error]` 类型规则 | 人工复核 |
| `pkg:npm/MyPackage@1.0`（大写 name） | `[]` | `[warning]` | strict 下人工复核；宽松下会被误放行 |
| `pkg:npm/mypkg?vcs_url=...`（越权 qualifier） | `[]` | `[info]` | strict 下复核/记录；宽松下无信号 |
| `pkg:pypi/django@1.11.1`（合规） | `[]` | `[]` | 放行 |
| `pkg:pypi/djan%zzgo`（坏百分号编码，盲区） | `[]` | `[]` | 两模式均放行，需独立补检 |

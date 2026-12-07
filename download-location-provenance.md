# 下载位置来源排查与 SBOM 合规报告处置结论

- 日期：2026-12-07
- 调查对象：`packageurl-python`，`setup.cfg` 声明版本 `0.17.6`，分支 `task/902`，基线提交 `c7c7b46`（"Set explicit workflow permissions and pin down actions (#227)"）
- 核心代码：
  - `src/packageurl/contrib/purl2url.py`（`get_download_url` 及全部生态推算规则）
  - `src/packageurl/contrib/route.py`（路由匹配与异常）
  - `spec/docs/known-qualifiers.md`（`download_url` / `repository_url` 的规范语义）
  - `tests/contrib/test_purl2url.py`（库自身锁定的行为）
- 场景：SBOM 合规报告逐条调用库的下载地址推算填充"下载位置"列，并要求标注地址来源——**清单自己声明**（`download_url` 限定符）、**按生态规则推算**（download router 规则）、或**无法确定**。
- 验证方式：直接用仓库源码（`PYTHONPATH=src`，Python 3.12.3）运行针对性探针、批次失败模拟和参考解析器；`PYTHONPATH=src python3 -m pytest tests -q` 结果 **985 passed**，其中 `tests/contrib/test_purl2url.py` **4 passed**。本文所有行为结论均有上述实际运行结果支撑。

---

## 0. 结论速览（对四个排查问题的直接回答）

1. **清单声明与规则推算同时给出地址时实际采用谁？各生态是否一致？**
   不一致，而且存在三种互相矛盾的取舍：
   - 对 **npm、cargo、gem/rubygems、maven、hackage、nuget、hex、golang、pub、swift、luarocks、conda、alpm、deb、apk** 等**有下载规则且规则成功返回**的生态，`get_download_url()` **先采用规则推算地址并立即返回，清单里的 `download_url` 限定符被静默忽略**（`purl2url.py:75-77` 的早返回）。实测 npm 条目同时带厂商声明地址时，报告得到的是 `https://registry.npmjs.org/...` 规则地址，厂商声明地址被丢弃——这正是审核发现的"报告地址与清单声明不一致"。
   - 对 **github / bitbucket / gitlab**，下载规则的处理函数**自己先读 `download_url` 限定符，声明优先**（`purl2url.py:689-691`），与上述生态正好相反（库测试 `tests/contrib/test_purl2url.py:117` 锁定了这一行为）。
   - 对 **generic、rpm、docker、pypi、cran、composer、cocoapods、sourceforge 及任何未注册类型**，没有下载路由，`NoRouteAvailable` 被吞掉后**只回退读取 `download_url` 限定符**（`purl2url.py:56-61, 80-81`）；`repository_url` 限定符在这条路径上**完全不被读取**，所以"只带 `repository_url`"的条目一律得到 `None`。
   - 另有一类**混合来源**：maven / deb / luarocks 的规则把清单里的 `repository_url` 当作拼接基址（`purl2url.py:400, 620/628, 528`），产出的地址既非纯声明也非纯规则。

2. **推算做不下去时给报告任务留下什么结果？怎样波及同批组件？**
   有三种形态：
   - **无路由**：异常被 `_get_url_from_router` 捕获，`get_download_url` 返回 `None`（或回退到 `download_url` 限定符）。报告拿到空值，不中断，但 `None` 不带任何原因。
   - **规则执行抛异常**：deb 信息不全/未知发行版命名空间（`ValueError`/`NotImplementedError`，`purl2url.py:622-623, 635-636`）、apk 缺必备限定符（`ValueError`，`purl2url.py:665-668`）、golang 缺 version（`TypeError`，`purl2url.py:478-479` 配合 `716`）、畸形 purl（`PackageURL.from_string` 抛 `ValueError`，实测 `'garbage'`、`'pkg:'`、`None` 均抛）。这些异常**不在被捕获的 `NoRouteAvailable` 范围内，会穿透 `get_download_url`**。报告循环若没有逐条 `try/except`，整批在第一个坏条目处中止，**排在后面的组件全部得不到处理**（实测批次中第 6 条 deb 炸掉后，第 7–10 条全部未执行）；若报告批末统一写盘，整批报告丢失。
   - **"伪成功"地址**：规则不报错但拼出不可用 URL——conda 缺 `type` 限定符产出 `https://repo.anaconda.com/.../absl-py-0.4.1-py36h06a4308_0.None`（`purl2url.py:573-577`）；swift 缺 namespace/version 产出 `https://None/SomeLib/archive/None.zip`（`purl2url.py:513-516`）。这类地址最危险：会被当成正常推算结果写进报告。

3. **仅凭推算返回的地址能否还原来源？**
   **不能。** `get_download_url` 的返回类型是裸 `str | None`，`get_inferred_urls` 返回 `list[str]`，库没有任何"地址 + 来源"的结构化接口。同一个字符串可能来自限定符透传、规则模板、或规则与限定符的混合拼接；实测存在逐字符相同但来源不同的碰撞（npm 声明的 `download_url` 恰好等于规则模板地址时，两条路径返回值完全一致）。`None` 同样有多种收敛原因。**来源只能在调用现场采集，不能事后从 URL 反推，更不能按域名猜测。**

4. **报告怎样既保住其余组件、又不写入来源不实或无法核实的地址？**
   在报告任务一侧（不必等库升级）落地一个**带来源标签的结构化解析层 + 行级故障隔离 + 写入闸门**：
   - 每条组件先解析 purl；**`download_url` 限定符存在时统一按"清单声明"采用**（既符合合规语义，又能在调用规则之前短路，避开规则异常）；
   - 没有声明直链时，在隔离保护下调用 download router 取规则地址，标注"生态规则推算"，并做 URL 健全性检查（拦截 `.None`、`https://None/...` 这类模板残片）；
   - 只有 `repository_url` 或无任何线索、或规则无结果 → 记"无法确定"，`repository_url` 另列"仓库/注册表地址"，不得充当下载位置；
   - 任何异常 → 生成 `resolution_error` 行（含异常类型与消息），下载列写"无法确定（推算失败）"，**循环继续处理后续组件**；
   - 报告增加 `provenance / source_detail / error` 列与批次汇总、失败重算队列；对推算地址建议加 HTTP 可达性与 checksum 校验。
   - 本文第 5 节给出了**已在本仓库源码上实测 13/13 通过**的参考实现和批次循环写法。

---

## 1. 库的实际调用链

### 1.1 `get_download_url` 的逻辑（`src/packageurl/contrib/purl2url.py:71-81`）

```python
def get_download_url(purl):
    """
    Return a download URL inferred from the `purl` string.
    """
    download_url = _get_url_from_router(download_router, purl)
    if download_url:
        return download_url                       # (A) 规则有非空结果 -> 立即返回

    # Fallback on the `download_url` qualifier when available.
    purl_data = PackageURL.from_string(purl)
    return purl_data.qualifiers.get("download_url", None)   # (B) 否则才读声明限定符
```

辅助函数（`purl2url.py:56-61`）：

```python
def _get_url_from_router(router, purl):
    if purl:
        try:
            return router.process(purl)
        except NoRouteAvailable:
            return                            # 只吞“没有匹配规则”这一种异常
```

路由器（`src/packageurl/contrib/route.py:171-209`）：`process()` 先 `resolve()` 找唯一匹配规则，再**直接调用规则端点** `endpoint(string, ...)`（`route.py:183`）。因此规则函数内部抛出的任何异常（`ValueError`、`NotImplementedError`、`TypeError` 等）都会原样穿过 `process()` 和 `_get_url_from_router()`，只有 `resolve()` 在"零候选"时抛的 `NoRouteAvailable`（`route.py:199-200`）会被吞掉。

### 1.2 生态覆盖盘点（从 `download_router.route_map` 实测导出）

download router 共注册 18 条正则、覆盖 19 个 purl 类型名：

| 覆盖情况 | purl 类型 |
|---|---|
| 有**下载规则** | `cargo`、`gem`、`rubygems`、`npm`、`maven`、`hackage`、`nuget`、`github`、`bitbucket`、`gitlab`、`hex`、`golang`、`pub`、`swift`、`luarocks`、`conda`、`alpm`、`deb`、`apk` |
| 只有 **repo（仓库/页面）规则**，没有下载规则 | `pypi`（`purl2url.py:227-240`）、`cran`（`191-201`）、`composer`（`243-257`）、`cocoapods`（`309-316`） |
| 两个路由器都**没有规则** | `generic`、`rpm`、`docker`、`sourceforge` 及其他一切未注册类型 |

注意区分两个函数：`get_repo_url()`（`purl2url.py:64-68`，旧别名 `purl2url`/`get_url`，`103-104`）走 `repo_router`，产出的多是项目主页/版本页（如 `https://www.npmjs.com/package/...`），不是直接下载地址；其中 `cran` 的 repo 规则恰好返回源码包 tar.gz 地址（`purl2url.py:201`），但它不会被 `get_download_url()` 使用。`get_inferred_urls()`（`84-99`）依次调用两者并把所有非空结果放进一个**无标签列表**。若报告任务误用 `get_inferred_urls` 并取第一个元素填栏，可能把项目页面当成下载位置。

规范对两个限定符的定位（`spec/docs/known-qualifiers.md:21-28`）：

- `repository_url`："an extra URL for an alternative, non-default package repository or registry"——**替代仓库/注册表的基址**；
- `download_url`："an extra URL for a direct package web download URL"——**直接下载地址**。

即从规范语义看，只有 `download_url` 限定符是"清单声明的下载位置"；`repository_url` 是仓库位置，不能直接等同于下载文件 URL。

---

## 2. 问题一：声明与推算同时存在时的实际取舍

### 2.1 三条实际优先级路径

**路径 A —— 规则成功即覆盖声明（多数有下载规则的生态）。**
`get_download_url` 在规则返回真值时于 `purl2url.py:76-77` 直接返回，根本不会执行第 80-81 行的限定符回退。各规则函数也普遍不读取 `download_url` 限定符，而是按生态模板拼接官方地址。实测：

```
purl = pkg:npm/lodash@4.17.21?download_url=https://vendor.example.net/mirror/lodash-4.17.21.tgz
get_download_url -> 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz'
（清单声明的 vendor.example.net 地址被丢弃）
```

同类实测结果：

| 条目（简） | 清单自带信息 | `get_download_url` 实际返回 | 实际采用来源 |
|---|---|---|---|
| `npm/lodash@4.17.21` + 厂商 `download_url` | `download_url=vendor.example.net/...tgz` | `https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz` | **规则**（声明被覆盖） |
| `maven/.../commons-io@1.3.2` + `repository_url=repo.vendor.example/maven2` + `download_url=files.vendor...jar` | 两个限定符 | `https://repo.vendor.example/maven2/.../commons-io-1.3.2.jar` | **规则**（用声明的 repository_url 拼出；download_url 被忽略） |
| `cargo/rand@0.7.2` | 无 | `https://crates.io/api/v1/crates/rand/0.7.2/download` | 规则 |
| `gem/bundler@2.3.23` | 无 | `https://rubygems.org/downloads/bundler-2.3.23.gem` | 规则 |
| `deb/debian/attr@1:2.4.48-6?arch=amd64` | 无 | `https://deb.debian.org/debian/pool/main/a/attr/attr_2.4.48-6_amd64.deb` | 规则 |
| `apk/acct@6.6.4-r0?arch=x86&alpine_version=v3.11&repo=main` | 无 | `https://dl-cdn.alpinelinux.org/alpine/v3.11/main/x86/acct-6.6.4-r0.apk` | 规则 |

当规则因缺少关键坐标而返回 `None`（而非抛异常）时，才会落到限定符回退，例如 `pkg:cargo/abc`（无 version，`purl2url.py:350-351` 条件不满足返回 `None`）→ 继续读 `download_url`，无则 `None`（库测试 `test_purl2url.py:125` 锁定）。

**路径 B —— 无下载路由，或规则返回空：只认 `download_url` 限定符。**
`NoRouteAvailable` 被吞 → `_get_url_from_router` 返回 `None` → 第 80-81 行读限定符。实测覆盖场景与任务描述完全吻合：

| 条目类型 | 清单信息 | `get_download_url` 结果 |
|---|---|---|
| `generic/lxc-master.tar.gz` | 带 `download_url=https://salsa.debian.org/.../lxc-master.tar.gz` | 原样返回该声明地址（库测试 `:118`） |
| `rpm/centos/openssl@1.1.1` | 带 `download_url=https://vendor.example/openssl-1.1.1.rpm` | 原样返回声明地址 |
| `pypi/requests@2.31.0` | 带 `download_url=files.pythonhosted.org/...whl` | 原样返回声明地址（库测试 `:122`） |
| `generic/some-component@1.0` | **只有 `repository_url=https://repo.vendor.example/generic`** | `None`（`repository_url` 不被读取） |
| `rpm/centos/openssl@1.1.1` | 只有 `repository_url=https://vault.centos.org/...` | `None` |
| `docker/library/nginx@1.25` | 只有 `repository_url=https://registry.example.com` | `None` |
| `docker/library/nginx@1.25` | 一个限定符也没有 | `None` |
| `pypi/sortedcontainers@2.4.0` | 无 `download_url`（虽有 repo 规则） | `None`（库测试 `:128`） |
| `composer/psr/log@1.1.3` | 无 `download_url` | `None`（库测试 `:129`） |

**路径 C —— github/bitbucket/gitlab：规则内部声明优先（与路径 A 相反）。**
这三个类型的下载规则统一注册到 `build_repo_download_url`（`purl2url.py:438-443`），它调用模块级 `get_repo_download_url()`（`purl2url.py:675-701`），其开头就是：

```python
download_url = qualifiers.get("download_url")
if download_url:
    return download_url                      # 清单声明优先
if not (namespace and name and version):
    return
... return get_repo_download_url_by_package_type(...)   # 否则才拼归档地址
```

实测：

```
purl = pkg:github/yarnpkg/yarn@1.3.2?download_url=https://github.com/yarnpkg/yarn/releases/download/v1.3.2/yarn-v1.3.2.tar.gz&version_prefix=v
-> 返回清单声明的 releases/download 地址（而非 archive/v1.3.2.tar.gz）
purl = pkg:bitbucket/robeden/trove?download_url=https://bitbucket.org/robeden/trove/downloads/trove-3.0.3.zip   # 连 version 都没有
-> 仍返回声明地址
purl = pkg:github/nexb/scancode-toolkit@3.1.1?version_prefix=v（无 download_url）
-> 'https://github.com/nexb/scancode-toolkit/archive/v3.1.1.tar.gz'（规则推算）
```

库测试 `tests/contrib/test_purl2url.py:117,120` 明确锁定了 C 类的声明优先；`:90-96` 锁定了无声明时的规则拼接。

### 2.2 跨生态取舍一致性判定

**不一致。** 优先级不是一个贯穿全库的显式策略，而是三段代码位置的偶然组合：

1. 对外函数 `get_download_url` 文档暗示"路由推算为主、`download_url` 限定符为 fallback"（`purl2url.py:79` 注释）；
2. 但 github/bitbucket/gitlab 的路由端点内部又把限定符检查放到了最前面，**把 fallback 变成了主路径**；
3. 其余有规则的生态在端点内完全不看 `download_url`，于是"规则为主"被贯彻成"规则永远覆盖声明"；
4. `repository_url` 仅在 maven（`:400`）、deb（`:620,628`）、luarocks（`:528`）的规则里作为基址被消费；对任务点名的 generic/rpm/docker 以及 pypi 等无下载规则生态，它对 `get_download_url` 不可见。

测试覆盖也印证这是未被统一设计的状态：现有用例要么测"纯规则"（`:82-115`），要么测"无路由类型的限定符"（`:118-122`），要么测 github 系的声明优先（`:117,120`），**唯独没有"npm/cargo/maven 等路径 A 生态同时带 `download_url` 且规则也能生成地址"的冲突用例**。路径 A 对声明的覆盖是 `:76-77` 早返回的副作用，而非经过评审的优先级决策。

### 2.3 与审核发现的因果对应

- 审核发现"部分组件报告地址与厂商在清单里声明的不一致"：这些正是路径 A 条目——清单/SBOM 中由厂商或清单作者填入的 `download_url`（可能是厂商 CDN、私有镜像、带校验和的固定产物地址）被库按生态模板生成的官方默认地址替换。两个地址可能都能下载，但**不是清单声明的那个地址**，合规上属于来源被改写。
- "报告本身看不出哪些地址是推算得来的"：因为报告任务拿到的只是裸字符串，库不返回来源；报告又没有在调用前留存限定符原值，事后无法区分。
- 若同一批里混有 github 系和 npm 系条目，还会出现"有的听声明、有的听规则"的口径分裂，审核无法用一条规则解释报告。

---

## 3. 问题二：推算失败的结果与批次波及

### 3.1 三种失败形态的精确行为（均已实测）

**形态 1：无匹配路由 → 静默 `None`（或限定符回退）。**
`download_router.resolve()` 对 `pkg:generic/...`、`pkg:rpm/...`、`pkg:docker/...` 等抛 `NoRouteAvailable`（`route.py:200`），被 `purl2url.py:60` 捕获后返回 `None`；随后 `get_download_url` 执行限定符回退。最终：

- 有 `download_url` → 声明 URL（来源在返回值中不可见）；
- 只有 `repository_url` / 无任何限定符 → `None`。

报告任务看到的是 `None`。若报告代码把 `None` 直接写入单元格或写成空串，该组件表现为"下载位置缺失"；若任务把 `None` 误当成"推算成功但地址为空"，则不会有任何错误告警。

**形态 2：规则端点抛异常 → 穿透调用栈，可能炸掉整批。**
`_get_url_from_router` 只捕获 `NoRouteAvailable`，规则内异常全部上抛。实测触发点：

| 触发 purl | 异常 | 代码位置 |
|---|---|---|
| `pkg:deb/thirdparty/foo@1.0-1?arch=amd64`（namespace 非 debian/ubuntu 且无 `repository_url`） | `NotImplementedError: Unsupported distro namespace: thirdparty` | `purl2url.py:635-636` |
| `pkg:deb/debian?arch=amd64`（name=`debian`、version=None） | `ValueError: Both name and version must be present in deb purl` | `purl2url.py:622-623` |
| `pkg:apk/alpine/acct@6.6.4-r0`（缺 `arch/repo/alpine_version`） | `ValueError: All qualifiers (arch, repo, alpine_version) and name/version must be present in apk purl` | `purl2url.py:665-668` |
| `pkg:golang/github.com/foo/bar`（无 version） | `TypeError: 'NoneType' object is not iterable`（`escape_golang_path(None)` 遍历） | `purl2url.py:478-479` + `716` |
| `'garbage'` / `'pkg:'` / `None`（畸形或空 purl） | `ValueError`（`PackageURL.from_string`） | 实测；回退路径 `purl2url.py:80` 同样会抛 |
| 对上述 deb 坏例调用 `get_inferred_urls()` | 同样抛 `NotImplementedError`（repo 路由无 deb 规则先返回 None，download 规则随即炸） | `purl2url.py:88-97` |

**形态 3：规则"成功"返回不可用地址（伪成功，最隐蔽）。**

```
pkg:conda/absl-py@0.4.1?build=py36h06a4308_0&channel=main&subdir=linux-64   # 缺 type 限定符
-> 'https://repo.anaconda.com/pkgs/main/linux-64/absl-py-0.4.1-py36h06a4308_0.None'
                                                                    ^^^^^^^^^^^^^^ 字面 .None 后缀
pkg:swift/SomeLib                                                              # 缺 namespace/version
-> 'https://None/SomeLib/archive/None.zip'
```

对应模板缺陷在 `purl2url.py:573-577`（`f"{name}-{version}.{req_type}"`，`req_type=None` 时拼成 `.None`）和 `purl2url.py:513-516`（守卫条件 `if not (namespace or name or version)` 无法拦截"有 name 但缺 namespace/version"）。这类返回值是合法字符串、不触发任何异常，报告若照填，等于把规则臆造且必然 404/不可解析的地址写成下载位置，并被标注为"推算"。

### 3.2 批次波及的实测模拟

用一个 10 条组件的批次（覆盖任务描述的全部数据形态，并把坏条目放在第 6 位、其后还有可成功条目），分别跑"朴素循环"和"加固解析层"。朴素循环完全复刻"报告任务逐条调用 `get_download_url`、循环内无保护"的写法：

```
NAIVE REPORT LOOP: rows[item] = purl2url.get_download_url(purl)  (no per-item guard)
==============================================================================
  processed C001: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz'
  processed C002: 'https://salsa.debian.org/lxc-team/lxc/-/archive/master/lxc-master.tar.gz'
  processed C003: None
  processed C004: None
  processed C005: None
  !! C006 raised NotImplementedError: Unsupported distro namespace: thirdparty
  -> exception escapes the loop; batch task aborts here.
  rows written before crash: ['C001', 'C002', 'C003', 'C004', 'C005']
  crashing component: C006; never processed (blast radius): ['C007', 'C008', 'C009', 'C010']
  -> report file for this batch would be missing/partial; task marked FAILED.
```

批次构成：C001 npm 带厂商 `download_url`（被规则覆盖）、C002 generic 带 `download_url`、C003 rpm 仅 `repository_url`、C004 docker 无限定符、C005 pypi 无 `download_url`、**C006 deb 未知命名空间（炸点）**、C007 apk 缺限定符、C008 golang 缺版本、C009 正常 maven、C010 generic 无线索。

波及机制与后果：

- **直接波及**：异常跳出 `for`，C007–C010 连调用都没有发生——其中 C009 本来能得到正确的 maven 规则地址，C010 本可被明确记为"无法确定"。一个坏组件连累同批所有后续组件。
- **报告落盘方式决定最终损害**：若结果在内存累积、批末一次性写报告，整批报告随异常丢失，任务标记失败（对应"个别批次在推算阶段中途失败"）；若逐条写盘，则留下前 5 条的半批报告，且 C001 的来源已被改写、C003–C005 的 `None` 没有原因列，合规报告同样不可用。
- 即使任务外层包了一个整批 `try/except`，粒度仍是整批：一个坏 purl 同样导致整批无结果。**隔离粒度必须是"每条组件"。**
- 失败本身是数据质量问题（apk/deb/golang 的 purl 缺字段或命名空间非默认），本可进入修复重算队列；但裸调用方式没有行级错误记录，运维侧连"是哪一条、为什么"都拿不到。

### 3.3 失败场景留给报告任务的"原始结果"清单

| 场景 | 库调用的可见结果 | 报告任务若不做结构化处理会得到 |
|---|---|---|
| 无路由 + 有 `download_url` | 返回声明 URL 字符串 | 一个无法识别来源的 URL（实际是声明） |
| 无路由 + 仅 `repository_url` | `None` | 空下载位置，原因不明 |
| 无路由 + 无限定符 | `None` | 空下载位置，原因不明 |
| 规则端点返回 `None` 且无声明 | `None` | 同上 |
| 规则端点返回 `None` 但有 `download_url` | 声明 URL 字符串 | 无法识别来源的 URL（实际是声明回退） |
| 规则端点抛异常 | 异常穿透 | 无行结果；无保护时整批中止 |
| 规则拼出畸形 URL | 畸形字符串（如 `.None`、`https://None/...`） | 被当作有效推算地址写入 |
| npm 等路径 A 双来源 | 规则 URL 字符串 | 声明地址被覆盖且无痕迹 |

---

## 4. 问题三：能否仅凭返回地址还原来源

**不能。** 理由如下，均由代码与实测支撑：

1. **契约里没有来源维度。** `get_download_url() -> str | None`（`purl2url.py:71`）、`get_repo_url() -> str | None`（`:64`）、`get_inferred_urls() -> list[str]`（`:84-99`）都只返回 URL 字符串。库中不存在 `(url, source, rule)` 之类的结果类型，也没有任何函数暴露"这个值来自哪个限定符/哪条规则"。
2. **同一字符串存在多条产生路径。**
   - 限定符透传：无路由类型在 `purl2url.py:81` 返回 `download_url`；github 系在 `:689-691` 返回同一限定符；
   - 规则模板拼接：npm/cargo/maven 等在各自端点内 `f"https://..."` 生成；
   - 混合拼接：maven/deb/luarocks 把清单的 `repository_url` 嵌进规则模板；github 系把清单的 `download_url` 作为规则输出。
   三条路径的产物在类型和值上完全同构。
3. **存在逐字符碰撞的实测实例。** 对同一个 `pkg:npm/lodash@4.17.21`：
   - 不带任何限定符 → `get_download_url` = `https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz`（规则）；
   - 带 `?download_url=https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz` → 返回值**逐字符相同**（路径 A 规则先返回，限定符未被读取；即便如此输出也相同）。
   报告拿到这个字符串时无法判断它是清单声明的还是规则推算的。反过来，github 无声明时规则拼出的 `.../archive/<ver>.tar.gz`，也完全可能是清单作者亲手填进 `download_url` 的同一字符串。
4. **`None` 同样不可区分。** "无路由且无限定符""规则缺坐标返回 None 且无限定符""回退 `qualifiers.get(...)` 得到 None"三种情况全部收敛为同一个 `None`。
5. **按域名猜测来源不可靠。** 规则域名是官方生态域名（如 `registry.npmjs.org`），但清单声明地址也可能恰好指向官方域名（厂商代发、镜像同步）；规则在 maven/deb/luarocks 中又会使用清单提供的域名。域名既不能证明"声明"也不能证明"推算"。

因此来源标签必须在**调用现场**采集：调用前读取 `PackageURL.qualifiers` 中的声明值，调用路由器时记录命中的规则名/端点，并对最终采用值做来源标注。事后从地址反推在原理上就不成立。

---

## 5. 问题四：报告的正确落地方式

### 5.1 设计原则

1. **结构化行结果**：每条组件产出 `(download_location, provenance, source_detail, error)`，`provenance` 取四值：
   - `manifest_declared`——清单 `download_url` 限定符自带的直链（任务所说"清单自己声明的"）；
   - `ecosystem_rule_inferred`——库 download router 规则按生态模板推算（任务所说"按生态规则推算的"）；
   - `undetermined`——没有可用声明直链且无规则结果（任务所说"只能记为无法确定"）；
   - `resolution_error`——解析或规则执行失败，需修数据/重算。
2. **统一且显式的优先级：声明优先，规则补缺。** 报告层先取 `download_url`，存在即采用并标 `manifest_declared`；不存在才调用规则并标 `ecosystem_rule_inferred`；都没有则 `undetermined`。这与 `known-qualifiers.md` 对 `download_url` 的定义、与合规报告"如实记载清单陈述"的职责一致，也直接消除审核发现的覆盖问题。额外收益：声明条目在调用规则之前短路，**路径 A 中规则可能抛异常（deb/apk/golang）的问题对"自带 download_url"的组件不再发生**。若组织政策选择规则优先，也必须同时保留两个候选值、记录最终取舍，不能再使用裸返回值。
3. **写入闸门（不把不实/不可核实地址写成下载位置）**：只有 `manifest_declared` / `ecosystem_rule_inferred` 且通过 URL 健全性检查的值才进入"下载位置"列；`undetermined` / `resolution_error` 在该列统一写"无法确定"，原因写入备注/错误列。健全性检查至少覆盖 scheme 为 http/https、host 非空且不是字面 `None`、URL 中不含 `None` 模板残片（拦截 conda `.None`、swift `https://None/...`）。建议进一步做 HTTP 可达性校验与 checksum 比对（purl 支持 `checksum` 限定符，SBOM 通常自带校验和）；校验失败的推算地址降级为"无法核实"，不得作为确定下载位置。
4. **`repository_url` 归位**：它是仓库/注册表基址，单独写入"仓库地址"列；对 generic/rpm/docker 等无下载规则的生态，**不得**把 `repository_url` 拼接或直接当作下载位置。
5. **行级故障隔离 + 批次可恢复**：循环体内每条独立 `try/except`，解析器自身外再加一层兜底；结果逐行增量落盘（JSONL/CSV）或每批原子写；批次结束输出四类计数与错误明细；`resolution_error` 进入修复重算队列。
6. **报告可审计**：保留 purl 原文、来源标签、命中规则名、错误类型/消息、可选的校验结果，使审核能逐条复核。

### 5.2 参考实现（基于库现有 API，不修改库；已在本仓库源码上 13/13 用例实测通过）

```python
import re
from dataclasses import dataclass, asdict
from urllib.parse import urlsplit

from packageurl import PackageURL
from packageurl.contrib import purl2url
from packageurl.contrib.route import NoRouteAvailable

MANIFEST_DECLARED = "manifest_declared"      # 清单 download_url 声明
RULE_INFERRED     = "ecosystem_rule_inferred"  # 生态规则推算
UNDETERMINED      = "undetermined"           # 无法确定
RESOLUTION_ERROR  = "resolution_error"       # 推算失败/数据问题

_NONE_TOKEN = re.compile(r"(^|[/.-])None([/.-]|$)")  # 拦截模板把 None 拼进 URL


def url_is_usable(url: str) -> bool:
    """写入下载列前的最低限度健全性检查（不做网络访问）。"""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return False
    if _NONE_TOKEN.search(url):  # 例如 .../x-1.0.None 或 https://None/...
        return False
    return True


@dataclass
class DownloadLocation:
    url: "str | None"
    provenance: str
    source_detail: str
    error: "str | None" = None


def resolve_download_location(purl_str: str) -> DownloadLocation:
    """
    返回带来源标签的下载位置结论。任何失败都收敛为结构化结果，不向调用方抛异常
    （purl 解析失败除外的兜底由批循环再包一层）。
    """
    # 1) 解析 purl；畸形 purl 是行级数据错误
    try:
        purl = PackageURL.from_string(purl_str)
    except Exception as exc:
        return DownloadLocation(
            None, RESOLUTION_ERROR, "PackageURL.from_string",
            f"{type(exc).__name__}: {exc}")

    qualifiers = purl.qualifiers or {}

    # 2) 清单自己声明的直链：统一优先，且在此短路以避开规则端点的异常
    declared = qualifiers.get("download_url")
    if declared:
        return DownloadLocation(
            declared, MANIFEST_DECLARED, "purl qualifier 'download_url'")

    # 3) 没有声明直链：在保护下查 download router，并记录命中的规则
    try:
        endpoint = purl2url.download_router.resolve(purl_str)
    except NoRouteAvailable:
        rule_url = None  # 该生态没有内置下载规则（generic/rpm/docker/pypi/...）
    except Exception as exc:
        return DownloadLocation(
            None, RESOLUTION_ERROR, "download_router.resolve",
            f"{type(exc).__name__}: {exc}")
    else:
        try:
            rule_url = endpoint(purl_str)  # 与 Router.process 相同的端点调用
        except Exception as exc:
            # deb/apk/golang 等规则在信息不足时会抛错：记为行错误，不波及他条
            return DownloadLocation(
                None, RESOLUTION_ERROR, f"rule for pkg:{purl.type}/",
                f"{type(exc).__name__}: {exc}")

    # 4) 规则结果必须通过写入闸门（拦截 conda/swift 式伪成功）
    if rule_url:
        if not url_is_usable(rule_url):
            return DownloadLocation(
                None, RESOLUTION_ERROR,
                f"rule pkg:{purl.type}/ returned unusable URL", rule_url)
        return DownloadLocation(
            rule_url, RULE_INFERRED, f"download_router rule pkg:{purl.type}/")

    # 5) 规则无结果：repository_url 只是仓库基址，不能充当下载位置
    if qualifiers.get("repository_url"):
        return DownloadLocation(
            None, UNDETERMINED,
            "only 'repository_url' present; it is a repository base, "
            "and no direct-download rule exists for this type")
    return DownloadLocation(
        None, UNDETERMINED, "no 'download_url' qualifier and no matching download rule")


PROVENANCE_LABEL = {
    MANIFEST_DECLARED: "清单声明",
    RULE_INFERRED: "生态规则推算",
    UNDETERMINED: "无法确定",
    RESOLUTION_ERROR: "推算失败",
}


def build_report_row(component: dict) -> dict:
    """批循环中的单行处理：最外层兜底确保一条组件永远不会炸掉整批。"""
    purl_str = component["purl"]
    try:
        loc = resolve_download_location(purl_str)
    except Exception as exc:  # 理论上解析器已收敛，这里是最后一道防线
        loc = DownloadLocation(
            None, RESOLUTION_ERROR, "report loop fallback",
            f"{type(exc).__name__}: {exc}")

    return {
        "component_id": component["id"],
        "component_name": component.get("name"),
        "purl": purl_str,
        # 写入闸门：只有可用的声明/推算地址才进下载位置列
        "download_location": (
            loc.url if loc.provenance in (MANIFEST_DECLARED, RULE_INFERRED)
            and loc.url else "无法确定"),
        "location_provenance": PROVENANCE_LABEL[loc.provenance],
        "provenance_code": loc.provenance,
        "source_detail": loc.source_detail,
        "repository_url": (PackageURL.from_string(purl_str).qualifiers or {}).get(
            "repository_url") if _safe_parse(purl_str) else None,
        "error": loc.error or "",
    }


def _safe_parse(purl_str):
    try:
        return PackageURL.from_string(purl_str)
    except Exception:
        return None
```

批处理骨架（配合逐条落盘与汇总）：

```python
import json, collections
rows, counts = [], collections.Counter()
with open("report_rows.jsonl", "w", encoding="utf-8") as sink:  # 增量落盘
    for component in batch:
        row = build_report_row(component)          # 内部已行级隔离
        rows.append(row)
        counts[row["provenance_code"]] += 1
        sink.write(json.dumps(row, ensure_ascii=False) + "\n")
        sink.flush()
# 批次摘要写入报告：各来源计数 + resolution_error 明细 -> 修复重算队列
```

该参考实现对前述全部关键情形的实测结果（13/13 通过）：npm 双来源→`manifest_declared` 且保留厂商地址；npm 无声明→`ecosystem_rule_inferred` 官方地址；github 双来源→`manifest_declared`；generic 带 `download_url`→`manifest_declared`；rpm 仅 `repository_url`、docker 无特性、pypi 无 `download_url`→`undetermined`；deb 未知命名空间→`resolution_error`（`NotImplementedError`）；apk 字段齐全→正常推算；conda 缺 `type`→`resolution_error`（畸形 `.None` 被闸门拦截），补 `type=tar.bz2`→正常推算；swift 缺件→`resolution_error`；畸形 purl→`resolution_error`。在第 3.2 节的 10 条批次上，加固版**全部 10 条都产出了行结果**（2 声明 / 1 推算 / 4 无法确定 / 3 推算失败），批次正常走完。

### 5.3 报告表结构建议

| 列 | 取值/说明 |
|---|---|
| `component_id` / `name` / `version` | 组件标识 |
| `purl` | 清单中的 purl 原文 |
| `download_location` | 通过写入闸门的 URL；否则固定写"无法确定" |
| `location_provenance` | `清单声明` / `生态规则推算` / `无法确定` / `推算失败` |
| `source_detail` | 如 `purl qualifier 'download_url'`、`download_router rule pkg:npm/` |
| `repository_url` | 清单自带的仓库/注册表基址（独立列，不充当下载位置） |
| `verification` | 可选：HTTP 状态、重定向链、checksum 比对结果 |
| `error` / `action` | 异常类型与消息；建议动作（补 arch/repo/alpine_version、补 repository_url、回源修正 purl、人工核实） |

### 5.4 数据修复与重算规则（针对 `resolution_error` 队列）

- `pkg:deb/<非 debian|ubuntu 命名空间>/...` 且无 `repository_url`：向清单源头确认发行版仓库并补 `repository_url`，或修正 namespace；同时确保有 `arch` 与 name/version。
- `pkg:apk/...`：补全 `arch`、`repo`、`alpine_version` 及 name/version（规则要求四者齐全）。
- `pkg:golang/...`：补 version（否则库内 `escape_golang_path(None)` 崩溃；这也是库的缺陷）。
- `pkg:conda/...`：补 `type`（`conda`/`tar.bz2`），否则规则产出 `.None`。
- 畸形 purl / `None`：退回 SBOM 生成方修正。
- 仅 `repository_url` 的 generic/rpm/docker：当前内置推算无规则，若合规要求直链，只能向清单/厂商补 `download_url` 或接入外部数据源（如生态 API），报告中保持"无法确定"。

### 5.5 对库本身的根因改进建议（报告任务不必等待）

1. 统一并显式化优先级策略（建议声明 `download_url` 优先、规则补缺），消除路径 A/C 的口径分裂；
2. 规则端点对信息不足返回 `None` 或抛出自定义、可分类的异常，并在 `get_download_url` 内捕获规则异常后回退/返回结构化结果，而不是让 `ValueError/TypeError/NotImplementedError` 穿透；
3. 新增结构化 API，例如 `resolve_download_location(purl) -> DownloadLocation(url, provenance, rule)`，让调用方无需自行复刻路由器；
4. 修复 conda 缺 `type` 拼出 `.None`（`purl2url.py:573-577`）、swift 缺件拼出 `https://None/...`（`:513-516`）、golang 缺 version 时 `escape_golang_path(None)` 崩溃（`:478-479,716`）；
5. 补充"规则生态同时带 `download_url`"的冲突测试用例，锁定预期优先级。

---

## 6. 验证记录（可复现）

- 基线测试：`PYTHONPATH=src python3 -m pytest tests -q` → `985 passed`；`PYTHONPATH=src python3 -m pytest tests/contrib/test_purl2url.py -q` → `4 passed`。
- 行为探针：对 25 个代表性 purl 直接调用 `purl2url.get_download_url()`，逐条记录返回值或异常类型/消息（关键结果已摘录于第 2、3 节）。
- 批次模拟：10 条组件、坏条目位于第 6 位，分别运行无保护循环（在 C006 中断，C007–C010 未处理）与第 5.2 节加固解析器（10/10 出行、计数 `{manifest_declared:2, ecosystem_rule_inferred:1, undetermined:4, resolution_error:3}`）。
- 参考解析器断言：13 个用例全部 `PASS`（含双来源优先级、三类无信息生态、四类异常/畸形、conda 正常与缺 type、畸形 purl）。
- 路由清单：通过 `purl2url.download_router.route_map` / `repo_router.route_map` 实测导出第 1.2 节覆盖矩阵。

## 附：关键代码位置索引

| 事实 | 位置 |
|---|---|
| `get_download_url`：规则先返回、限定符后回退 | `src/packageurl/contrib/purl2url.py:71-81` |
| `_get_url_from_router` 只吞 `NoRouteAvailable` | `src/packageurl/contrib/purl2url.py:56-61` |
| `get_inferred_urls` 返回无标签 URL 列表 | `src/packageurl/contrib/purl2url.py:84-99` |
| github/bitbucket/gitlab 下载规则（声明优先） | `src/packageurl/contrib/purl2url.py:438-443, 675-701`（限定符优先在 `689-691`） |
| npm 下载规则（不读 `download_url`） | `src/packageurl/contrib/purl2url.py:368-385` |
| maven 下载规则（`repository_url` 作 base） | `src/packageurl/contrib/purl2url.py:388-407` |
| deb 规则与两处异常 | `src/packageurl/contrib/purl2url.py:607-647`（`622-623`、`635-636`） |
| apk 规则与必填校验 | `src/packageurl/contrib/purl2url.py:650-672`（`665-668`） |
| golang 规则与 `None` 崩溃点 | `src/packageurl/contrib/purl2url.py:460-485, 705-722` |
| conda `.None` 模板缺陷 | `src/packageurl/contrib/purl2url.py:537-578` |
| swift `https://None/...` 模板缺陷 | `src/packageurl/contrib/purl2url.py:502-516` |
| luarocks 以 `repository_url` 为 base | `src/packageurl/contrib/purl2url.py:519-534` |
| 路由器匹配/调用与 `NoRouteAvailable` | `src/packageurl/contrib/route.py:95-97, 171-209` |
| 限定符规范语义 | `spec/docs/known-qualifiers.md:21-28` |
| 库已锁定的优先级/回退用例 | `tests/contrib/test_purl2url.py:79-133`（关键：`117-122, 124-129`） |

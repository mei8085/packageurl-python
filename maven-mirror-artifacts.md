# Maven 私服构件地址推算诊断：带 `classifier` / `type` / `repository_url` 的 PURL

> 场景：隔离网络中的构建机只能从内部 Maven 私服取件，下载地址按 SBOM 中的 `pkg:maven/...` purl **离线推算**。
> 本文排查 `packageurl-python` 当前的 Maven 地址推算逻辑，指出限定符组合与 Maven 仓库实际布局不符之处，
> 区分坐标可确定部分与离线不可确定部分，并评估来自外部清单的限定符能否把地址引出预期构件目录。

- 排查对象：
  - `src/packageurl/contrib/purl2url.py` —— `build_maven_repo_url()`（`purl2url.py:319-334`）、`build_maven_download_url()`（`purl2url.py:388-407`）、`get_download_url()`（`purl2url.py:71-81`）
  - 反向映射 `src/packageurl/contrib/url2purl.py:227-259`（`build_maven_purl()`）
  - 规范依据：`spec/purl-specification.md`（qualifiers / `repository_url` 定义）、`spec/types/maven-definition.json`、`spec/tests/types/maven-test.json`
- 代码版本：packageurl-python `0.17.6`，提交 `c7c7b46`（分支 `task/896`）。仓库全量测试 **985 项通过**；但 Maven 下载地址用例（`tests/contrib/test_purl2url.py:97-100`）只覆盖无修饰、`type=pom`、`classifier=sources` 等快乐路径，没有覆盖尾斜杠、限定符冲突、快照、非根仓库、非法字符等情形。
- 验证方式：用仓库源码实际运行探针（`tmp/probe_maven.py`、`tmp/probe_roundtrip.py`、`tmp/probe_loopback.py`；`tmp/` 已被 `.gitignore` 忽略），并对 Maven Central 与 Apache Snapshot 仓库的真实目录/HTTP 状态做了核验，核验时间 **2026-12-07**。

---

## 0. 结论速览

1. **哪些组合推错**：核心公式 `{repository_url}/{groupId 点转斜杠}/{artifactId}/{version}/{artifactId}-{version}[-{classifier}].{type}` 对最常见组合（默认 jar、`type=pom`、`classifier=sources`、`classifier=x86&type=dll`）与布局一致；但下列组合会推出**布局上不存在的文件名或错误的仓库根**：
   - `repository_url` 带尾 `/` → 路径出现 `//`，Maven Central 边缘实测 **404**；
   - `type=pom` 与 `classifier` 同现 → 推出 `xxx-1.0-<c>.pom`，违反「POM 固定为 `artifactId-version.pom`、无 classifier 段」的布局不变量（实测 `commons-io-1.3.2-sources.pom` **404**）；
   - `type` 取值是 Maven 打包/构件处理器别名（`bundle`、`ejb`、`ejb-client`、`maven-plugin`、`test-jar`）时被直接当扩展名，实际落盘扩展名都是 `.jar`（实测 Felix `packaging=bundle` 的 `.jar` **200** / `.bundle` **404**；`commons-lang3` 的 `tests` 构件 `.jar` **200** / `-tests.test-jar` **404**）；
   - 只有 `classifier` 没有 `type` 时一律默认 `.jar`，对 `dll`/`so` 等分类原生构件取错文件；本库的 `url2purl` 反向映射还会把不在白名单内的扩展名（`dll`、`so`…）的 `type` 丢弃，造成 URL→purl→URL 往返断裂（实测 `jacob-1.14.3-x86.dll` 被反解成 `?classifier=x86`，再正向推成 `jacob-1.14.3-x86.jar`）；
   - `classifier`/`type` 大小写被原样拼接，而 Linux 私服存储大小写敏感，标准值实际为小写；
   - `version=1.0-SNAPSHOT` → 推出 `xxx-1.0-SNAPSHOT.jar`，快照仓实际存放时间戳文件名（`xxx-1.0-20261202.052231-35.jar`）并由 `maven-metadata.xml` 映射；
   - `repository_url` 无 scheme（`repo.spring.io/release`，规范测试本身就有此形态）、含 `?`/`#`、或指向深层目录而非仓库根，都会使根/路径结构失效或坐标重复；
   - 公式语法正确但清单断言的构件组合在目标仓不存在（规范自带示例 `batik-anim@1.9.1?type=zip&classifier=dist` 推出的 `batik-anim-1.9.1-dist.zip` 在 Central 实测 **404**）——这属于离线无法判定的存在性问题。
2. **能确定 / 不能确定**：坐标 + 布局规则可确定性地推出 group 路径、版本目录、文件名语法骨架、**每个坐标固定的 POM 路径**、校验和伴随文件名与 `maven-metadata.xml` 路径；但**内部私服根及其上下文路径、`type`↔扩展名/打包映射、限定符权威拼写与组合是否存在、SNAPSHOT 时间戳、服务器对 `//`/`..` 的归一化行为**，离线仅凭 purl 无法确定，必须由镜像配置、POM/元数据、镜像索引或清单自带的 `download_url`/`checksum` 补足，并对每条结果标注确定性等级（见 §3）。
3. **越界判断**：**能**。限定符值来自外部清单且在解析期被 percent-decode，随后被 f-string 原样拼进 URL，全程没有字符校验、路径转义、归一化或前缀约束：
   - `classifier`/`type` 中的 `/`、`..`（`%2F`、`%2E%2E` 编码形式同样会被解码）可使归一化路径逃出 `.../<artifactId>/<version>/`，最远可逃出仓库根前缀（实测归一化到 `/etc/passwd`）；
   - `?`/`#`（经 `%3F`/`%23` 注入）会把坐标段变成 query 或被 fragment 截断，请求目标变为另一个资源（实测 404，loopback 捕获到原始请求行）；
   - `repository_url` 是完整 URL 且被原样当作 base，可把下载地址整体重定向到任意主机（`https://attacker.example/...`）、用 userinfo 混淆权威（`https://mirror@attacker/...`），或在同主机内用 `..` 逃出声明的仓库前缀。
   隔离网内这些载荷通常表现为 404/连接失败，但「地址被引到预期构件目录/仓库根/主机之外」在字符串与 HTTP 请求层面均已成立。

---

## 1. 判断基准：Maven 仓库的实际布局

Maven 2/3 仓库（Central、Nexus、Artifactory 等均遵循同一布局）中，一个坐标 `groupId:artifactId:version` 的路径与文件名规则是：

```text
<repository-root>/<groupId 的 '.' 替换为 '/' >/<artifactId>/<version>/
    <artifactId>-<version>.pom                       # 坐标的 POM，固定无 classifier
    <artifactId>-<version>.jar                       # 主构件（packaging=jar 时）
    <artifactId>-<version>[-<classifier>].<ext>    # 附加/分类构件
    <artifactId>-<version>.<ext>.sha1|.md5|.sha256|.asc   # 伴随校验/签名
    maven-metadata.xml                              # 快照解析 / 版本列表
```

要点（本诊断的判定基准）：

1. **仓库根（repository root）** 是其下第一级目录就是 groupId 首段（如 `org/`、`net/`、`com/`）的那个 URL 前缀。典型根：
   - Maven Central：`https://repo.maven.apache.org/maven2/`（等价 `https://repo1.maven.org/maven2/`）；
   - Google Maven：`https://maven.google.com`（根下直接是 `com/`，**没有** `/maven2`）；
   - 私服通常带上下文路径：Nexus 2/3 组仓库形如 `https://mirror.internal/repository/maven-public/`，Artifactory 形如 `https://mirror.internal/artifactory/libs-release/`。
   PURL 规范对 `repository_url` 的定义是「an extra URL for an alternative, non-default package repository or registry」（`spec/purl-specification.md:482`），Maven 类型定义的默认值带尾斜杠 `https://repo.maven.apache.org/maven2/`（`spec/types/maven-definition.json:9`），其示例 `repository_url=https://maven.google.com` 也是根形态。**因此代码把它当作「根前缀 + 坐标相对路径」拼接是符合规范语义的，但对根的形态没有任何归一化或校验。**
2. **文件名语法**：`{artifactId}-{version}` 是词干；有 classifier 时插入 `-<classifier>`；最后是 `.` + 构件扩展名。classifier 是附加构件的鉴别段（`sources`、`javadoc`、`tests`、`linux-x86_64`、`x86`…），**POM 文件本身永远是 `<a>-<v>.pom`，不带 classifier**。
3. **`type`（Maven 依赖坐标里的 type / ArtifactHandler 类型）与文件扩展名不总是 1:1**。Maven 类型定义自己也警告：「Maven uses a concept / coordinate called packaging which does not map directly 1:1 to a file extension」（`maven-definition.json:37`）。常见映射：

   | Maven `type` / `<packaging>` | 实际文件扩展名 | 典型文件名 |
   |---|---|---|
   | `jar`（默认） | `jar` | `foo-1.0.jar` |
   | `pom` | `pom` | `foo-1.0.pom` |
   | `war` / `ear` / `rar` | 同名 | `foo-1.0.war` |
   | `zip` / `tar.gz` / `aar` | 同名（多段扩展名保留） | `foo-1.0-dist.zip`、`foo-1.0-dist.tar.gz` |
   | `dll` / `so` 等自定义原生类型 | 与 type 相同 | `jacob-1.14.3-x86.dll`、`native-1.0-linux-x86_64.so` |
   | `ejb` / `ejb-client` / `maven-plugin` | **`jar`**（handler 映射） | `foo-1.0.jar` |
   | `test-jar` | **`jar`**，且常规带 `classifier=tests` | `foo-1.0-tests.jar` |
   | `bundle`（OSGi，maven-bundle-plugin） | **`jar`** | `org.apache.felix.framework-7.0.5.jar` |

4. **SNAPSHOT 与动态版本**：快照版本目录中存放的是带时间戳与构建号的构件（如 `foo-1.0-20261202.052231-35.jar`），并用同目录 `maven-metadata.xml` 把 `1.0-SNAPSHOT` 映射到具体时间戳版本；`<a>-<v>-SNAPSHOT.jar` 这种「基础快照名」文件不在快照仓库中存储。
5. **布局合法 ≠ 构件存在**：任何符合语法的文件名都可能因为清单断言错误、构件未发布、分类名/扩展名不符而 404；离线推算只能保证「形状符合布局」，存在性必须靠镜像核验。

---

## 2. 限定符组合与实际布局不符的清单（问题 1）

当前实现只有一行拼接（`purl2url.py:404-407`）：

```python
if namespace and name and version:
    namespace = namespace.replace(".", "/")
    classifier = f"-{classifier}" if classifier else ""
    return f"{base_url}/{namespace}/{name}/{version}/{name}-{version}{classifier}.{maven_type}"
```

`build_maven_repo_url()`（目录 URL）共用同一个 `base_url` 取值（`purl2url.py:330-334`），同样不做 `rstrip("/")` 与校验，但不涉及文件名/classifier/type。

### 2.0 先确认：公式正确的组合（不应误改）

| PURL | 现实现输出（与布局一致） | 核验 |
|---|---|---|
| `pkg:maven/org.apache.commons/commons-io@1.3.2` | `…/commons-io/1.3.2/commons-io-1.3.2.jar` | 单斜杠基线 HTTP 200 |
| `…@1.3.2?type=pom` | `…/commons-io-1.3.2.pom` | HTTP 200 |
| `pkg:maven/org.apache.commons/commons-math3@3.6.1?classifier=sources` | `…/commons-math3-3.6.1-sources.jar` | 标准布局（jacob 目录中同类 `*-sources.jar` 实测存在） |
| `pkg:maven/net.sf.jacob-projec/jacob@1.14.3?classifier=x86&type=dll` | `…/jacob-1.14.3-x86.dll` | Central 目录实测存在 `jacob-1.14.3-x86.dll`（HTTP 200） |
| `pkg:maven/groovy/groovy@1.0?repository_url=https://maven.google.com` | `https://maven.google.com/groovy/groovy/1.0/groovy-1.0.jar` | 根形态拼接正确（`maven.google.com` 即仓库根） |

下面是**会取错文件或被私服 404** 的组合。表中「当前推算」均为用本仓库代码实际运行所得。

### 2.1 总览矩阵

| 编号 | 限定符组合 | 当前推出的文件名 / 仓库根 | 按布局应得到的结果 | 实测证据 |
|---|---|---|---|---|
| M1 | `repository_url` 以 `/` 结尾 | 根与坐标间出现 `//`：`<root>//org/example/foo/1.0/foo-1.0.jar` | `rstrip('/')` 后单斜杠：`<root>/org/example/foo/1.0/foo-1.0.jar` | `repo.maven.apache.org` 与 `repo1.maven.org` 的双斜杠 URL 均 **404**，单斜杠 **200**；loopback 抓到 urllib 原始请求行保留 `//` |
| M2 | `type=pom` 且 `classifier=<c>` | `foo-1.0-<c>.pom` | POM 永远是 `foo-1.0.pom`（无 classifier 段）；若清单要的是分类构件，则应为 `foo-1.0-<c>.jar`（或对应扩展名）。两种意图冲突，离线不能替清单消歧，应标记歧义并给出候选 | `…/commons-io/1.3.2/commons-io-1.3.2-sources.pom` **404**；`commons-io-1.3.2.pom` **200** |
| M3 | `type=bundle` / `ejb` / `ejb-client` / `maven-plugin` / `test-jar` 等处理器别名 | `foo-1.0.bundle`、`foo-1.0.ejb`、`foo-1.0.test-jar`… | 经 ArtifactHandler 映射后扩展名均为 `.jar`；`test-jar` 常规配 `classifier=tests` → `foo-1.0-tests.jar` | Felix `org.apache.felix.framework:7.0.5` POM 为 `<packaging>bundle</packaging>`：`…-7.0.5.jar` **200**，`…-7.0.5.bundle` **404**；`commons-lang3:3.14.0` 的 `commons-lang3-3.14.0-tests.jar` **200**，`…-tests.test-jar` **404** |
| M4 | 只有 `classifier=<c>`、无 `type`（含由 URL 反解得到的 purl） | 一律补默认 `jar`：`foo-1.0-<c>.jar` | 若分类构件是原生库/其他类型，应得 `foo-1.0-<c>.<真实扩展名>`（如 `jacob-1.14.3-x86.dll`、`native-1.0-linux-x86_64.so`）；扩展名在 purl 中缺失，离线不可推断，默认 jar 只是 purl 规范的约定值 | 真实 `jacob-1.14.3-x86.dll` **200**；`url2purl` 反解该 URL 得 `pkg:maven/net.sf.jacob-project/jacob@1.14.3?classifier=x86`（`type` 被丢弃），再正向推算得 `jacob-1.14.3-x86.jar`（不存在 → 404）；`.so` 同理往返断裂 |
| M5 | `classifier`/`type` 含大写或其他大小写变体（`Sources`、`JAR`） | `foo-1.0-Sources.JAR`（原值拼接） | 对标准枚举应按仓内实际拼写归一为小写 `foo-1.0-sources.jar`；但任意自定义 classifier 的大小写是构件身份的一部分，**不能离线强行归一**，只能原值拼接并标注待核验 | Maven 路径在 Linux 私服存储上大小写敏感；Central 上标准 classifier/扩展名全部小写 |
| M6 | `version=1.0-SNAPSHOT`（可再带 classifier） | `foo-1.0-SNAPSHOT.jar` / `foo-1.0-SNAPSHOT-sources.jar` | 坐标只能确定快照目录 `…/foo/1.0-SNAPSHOT/` 与其中的 `maven-metadata.xml`；实际构件为 `foo-1.0-<timestamp>-<buildNumber>.jar`（classifier 构件同理带时间戳），需读元数据或使用 SBOM 已解析版本 | Apache 快照仓 `maven-jar-plugin/3.5.2-SNAPSHOT/` 目录仅有 `maven-jar-plugin-3.5.2-20261202.052231-35.jar/.pom` 与 `maven-metadata.xml`；metadata 中 `<timestamp>20261202.052231</timestamp><buildNumber>35</buildNumber>` 按 extension 映射 |
| M7 | `repository_url` 不带 scheme（如 `repo.spring.io/release`） | 得到无 scheme、无 netloc 的相对串 `repo.spring.io/release/org/example/foo/1.0/foo-1.0.jar` | 形态上应补全为 `https://repo.spring.io/release/org/...`；但隔离网内该公网根不可达，真实取件根必须由内网镜像配置给出（见 §3） | `spec/tests/types/maven-test.json:136-159` 把 `repository_url=repo.spring.io/release` 作为合法 roundtrip 输入——规范只保证 purl 语法，不保证推得 URL 可请求 |
| M8 | `repository_url` 含 query/fragment（`…/maven2?x=1`；值内 `#` 经 `%23` 解码） | `…/maven2?x=1/org/example/.../foo-1.0.jar`（坐标段全部落入 query）；或文件名处 `…-sources#evil.jar` 被截断为 `…-sources` | 仓库根不得携带 query/fragment；应拒绝或剥离后再拼，得到 `…/maven2/org/example/...` | loopback 原始请求行：`/maven2?x=1/org/.../foo-1.0.jar`、`/.../foo-1.0-sources`（fragment 不发送）；Central 同类 `…/foo-1.0-sources?evil=1.jar` **404** |
| M9 | `repository_url` 填的是深层目录（如某版本目录 `…/maven2/org/example/foo/1.0`） | 坐标被重复拼接：`…/1.0/org/example/foo/1.0/foo-1.0.jar` | 根必须是「其下第一级为 group 首段」的仓库根；应取 `…/maven2`（或私服实际根），由配置明确 | 布局定义（§1）；拼接逻辑对根的层级无任何感知 |
| M10 | 组合语法正确但清单断言的构件不存在：`…/batik-anim@1.9.1?type=zip&classifier=dist` | `…/org/apache/xmlgraphics/batik-anim/1.9.1/batik-anim-1.9.1-dist.zip` | 公式符合文件名 grammar，但该坐标目录实际只有 `batik-anim-1.9.1.jar/.pom/-sources.jar/-javadoc.jar`；该 dist zip 在 Central **404**（Batik 的分发包属于聚合构件 `org.apache.xmlgraphics:batik`，不是 `batik-anim`）。离线无法纠正，只能标注「布局合法、存在性未知」并回源核验 | 目录列表 + URL 状态 **404**（`spec/types/maven-definition.json:46` 自己把它作为语法示例） |
| M11 | SBOM 同时带 `download_url` 限定符 | `get_download_url()` 先跑路由，Maven 完整坐标的路由函数永远返回推算串，`download_url` 回退（`purl2url.py:79-81`）对 maven 实际不可达 | 清单若给出精确 `download_url`（或 `file_name`/`checksum`），离线流水线应优先采用/交叉校验，而不是用猜测路径覆盖 | 代码控制流：`_get_url_from_router` 命中即返回（`purl2url.py:75-77`） |

### 2.2 典型错例的完整对照（以内部镜像 `https://maven-mirror.internal/repository/maven-public` 为根）

```text
PURL : pkg:maven/org.example/foo@1.0?repository_url=https://maven-mirror.internal/repository/maven-public/
代码 : https://maven-mirror.internal/repository/maven-public//org/example/foo/1.0/foo-1.0.jar
布局 : https://maven-mirror.internal/repository/maven-public/org/example/foo/1.0/foo-1.0.jar
问题 : M1 双斜杠；部分私服/反代/对象存储严格匹配路径时直接 404（Central 实测双斜杠即 404）

PURL : pkg:maven/org.example/foo@1.0?type=pom&classifier=sources
代码 : https://<root>/org/example/foo/1.0/foo-1.0-sources.pom
布局候选 A（清单要 POM）: https://<root>/org/example/foo/1.0/foo-1.0.pom
布局候选 B（清单要源码构件）: https://<root>/org/example/foo/1.0/foo-1.0-sources.jar
问题 : M2 一个 URL 同时违反 POM 命名不变量与 classifier/type 语义；离线只能二选一或都试，不能拼出第三种文件

PURL : pkg:maven/org.example/foo@1.0?type=bundle
代码 : https://<root>/org/example/foo/1.0/foo-1.0.bundle
布局 : https://<root>/org/example/foo/1.0/foo-1.0.jar
问题 : M3 packaging 别名被当成扩展名（Felix 实证）

PURL : pkg:maven/net.sf.jacob-project/jacob@1.14.3?classifier=x86
代码 : https://<root>/net/sf/jacob-project/jacob/1.14.3/jacob-1.14.3-x86.jar
布局 : https://<root>/net/sf/jacob-project/jacob/1.14.3/jacob-1.14.3-x86.dll
问题 : M4 缺 type 时默认 jar；真实构件是 dll（Central 200）

PURL : pkg:maven/org.apache.maven.plugins/maven-jar-plugin@3.5.2-SNAPSHOT
代码 : https://<root>/org/apache/maven/plugins/maven-jar-plugin/3.5.2-SNAPSHOT/maven-jar-plugin-3.5.2-SNAPSHOT.jar
布局 : 目录 …/3.5.2-SNAPSHOT/maven-metadata.xml  ->  <timestamp>-<buildNumber> 映射
     : https://<root>/org/apache/maven/plugins/maven-jar-plugin/3.5.2-SNAPSHOT/maven-jar-plugin-3.5.2-20261202.052231-35.jar
问题 : M6 基础快照名在快照仓不存在
```

---

## 3. 坐标可确定的部分 vs 离线不可确定的部分（问题 2）

离线推算的正确做法不是「把 purl 字符串填进模板就当下载地址」，而是把输出拆成**确定性路径片段**与**需要外部数据/如实标注的未知项**。

### 3.1 仅由坐标 + Maven 布局规则即可确定（可直接拼接，但仍建议 HEAD 核验存在性）

| 片段 | 确定规则 | 备注 |
|---|---|---|
| group 路径前缀 | `namespace`（groupId）中每个 `.` → `/` | 代码已做 `namespace.replace(".", "/")`；groupId 大小写敏感，必须保留原值 |
| 版本目录 | `<groupPath>/<name>/<version>/` | name/version 大小写敏感 |
| 文件名词干 | `<name>-<version>` | 与目录段使用同一组坐标值 |
| 分类段 | `classifier` 存在且为安全单段时 → `-<classifier>` | 语法位置确定；**值的拼写与是否存在需核验**（M5/M10） |
| 扩展名骨架 | `.<type>`，缺省按 purl 类型定义取 `jar` | 仅当 `type` 是直接扩展名（jar/pom/war/zip/dll…）时完整确定；handler 别名需映射表（M3），缺省类型对非 jar 构件不可靠（M4） |
| **POM 固定路径** | `<versionDir>/<name>-<version>.pom` | 与 qualifier 无关、恒成立；离线流水线应优先取它，以读取 `<packaging>`、依赖与附件信息 |
| 校验和/签名路径 | 对任一已确定的构件 URL 追加 `.sha1` / `.md5` / `.sha256` / `.asc` | 私服是否存储该伴随文件取决于仓库策略 |
| 元数据路径 | 构件级 `<groupPath>/<name>/maven-metadata.xml`；快照级 `<versionDir>/maven-metadata.xml` | 解析 SNAPSHOT、版本范围、时间戳的唯一离线附近数据源（需对镜像发一次 HTTP 请求） |

### 3.2 离线条件下无法从 purl 确定、只能如实标注或引入外部数据的部分

| 未知项 | 为什么 purl 给不出 | 离线可行的补足方式 |
|---|---|---|
| **内部私服根 URL / 上下文路径** | `repository_url` 是清单作者声明的「替代仓库」，可能写的是公网 Central/Spring/Google 或某个深层目录；隔离构建机的唯一取件根是环境配置（Nexus/Artifactory 地址、group repo 名、反代前缀），与清单值之间没有可由坐标推导的映射 | 构建系统注入 `MAVEN_MIRROR_ROOT`（或 settings.xml 的 `<mirror>`/`<repository>`）；对 `repository_url` 做 host 白名单校验，不在白名单则忽略并改用配置根，同时标注 `root_overridden` |
| **构件在目标私服是否存在** | 布局只规定命名；清单的 qualifier 断言可能错误（M10 实证 404），私服可能未代理该仓库或未缓存 | 下载前 `HEAD`/`GET` 核验；维护离线镜像索引（预同步的目录列表/maven-metadata/仓库索引）；404 时把 purl 与推得 URL 写入诊断队列而非反复猜测文件名 |
| **`type` → 真实扩展名 / packaging 映射** | purl 的 `type` 语义是 Maven 依赖坐标 type，与 `<packaging>`、ArtifactHandler 扩展名不是一一对应（M3）；缺省 `jar` 是规范默认值而非事实（M4） | 用内置 handler 映射表处理常见别名；取固定路径的 POM 读 `<packaging>`；对 classifier 构件以清单/仓库元数据为准 |
| **classifier/type 的权威拼写与组合** | 限定符值是外部清单的自由字符串（规范允许任意 Unicode，只需 percent-encoding）；大小写、连字符、平台后缀都是构件身份 | 对标准枚举（`sources`/`javadoc`/`tests`、`jar`/`pom`/`war`…）可做小写归一；任意值原样使用并标注 `spelling_unverified` |
| **SNAPSHOT / 动态版本的实际文件名** | purl version 是不透明字符串，`1.0-SNAPSHOT` 不含时间戳/buildNumber | 读 `<versionDir>/maven-metadata.xml`（按 extension 取 `snapshotVersion/value`）；或要求 SBOM 提供已解析版本、`download_url`、`checksum`；在此之前只能给出目录/metadata URL，**不得**输出 `*-SNAPSHOT.jar` 作为确定下载地址（M6） |
| **服务器对畸形路径的归一化行为** | `//`、`..`、编码分隔符在不同 HTTP 栈/私服/反代上处理不同（Central 对双斜杠与注入串回 404；其他私服可能归一化后 200） | 以目标私服实测为准；但推算器自身应输出**规范、安全**的 URL，把归一化责任留给自己而不是服务器 |
| **认证 / 仓库 ID / 特殊请求头** | purl 不含凭据 | 由构建环境的 Maven settings / 凭据助手提供 |
| **期望校验和** | 仅当清单带 `checksum` 限定符时可得（规范定义的 `algorithm:hex` 列表） | 用 `checksum` 与下载产物比对；缺失则标注 `checksum_unavailable` |

### 3.3 建议的结果标注模型

推算器对每条 purl 不应只返回一个字符串，而应返回「URL + 确定性状态 + 备注」，例如：

```json
{
  "purl": "pkg:maven/org.example/foo@1.0?classifier=sources",
  "derived_url": "https://maven-mirror.internal/repository/maven-public/org/example/foo/1.0/foo-1.0-sources.jar",
  "status": "deterministic",
  "determined_from_coordinates": ["group_path", "version_dir", "file_stem", "classifier_segment", "extension=jar(default)"],
  "unknown_offline": ["artifact_existence_in_mirror", "checksum"],
  "warnings": []
}
```

状态分级建议：

- `deterministic`：坐标完整、限定符组合无冲突、值通过字符约束、路径前缀断言通过；URL 形状可直接使用（仍需 HEAD 核验）。
- `normalized`：对根尾斜杠、标准枚举大小写等做了**无损且符合布局**的归一化；在 `warnings` 记录原始值与变换。
- `ambiguous`：如 M2/M4，限定符组合存在多种布局解释；输出候选 URL 列表（如 `foo-1.0.pom` 与 `foo-1.0-sources.jar`）并要求清单/镜像裁决，禁止静默选一个。
- `metadata_required`：SNAPSHOT 等；输出版本目录与 `maven-metadata.xml` 地址作为下一步。
- `external_url_preferred`：清单含 `download_url`/`file_name`；以外部精确地址为准，推得地址仅作交叉校验。
- `unsafe_rejected`：限定符含越界字符或 `repository_url` 不在允许范围；不生成请求地址，记录原因。

---

## 4. 外部清单限定符能否把地址引到预期构件目录之外（问题 3）

### 4.1 数据流与缺陷位置

```text
外部 SBOM 中的 purl 字符串
  → PackageURL.from_string()
      · qualifier key 被 strip + lower()（src/packageurl/__init__.py:281）
      · qualifier value 经 unquote() percent-decode（normalize_qualifiers(encode=False)，
        get_quoter(False) → unquote，__init__.py:109-118, 279-284）
      · 对 value 不做字符集/路径语义校验（只校验 key，__init__.py:286-304）
  → build_maven_download_url() / build_maven_repo_url()
      · base_url = qualifiers.get("repository_url", <默认 Central>)   # 原样
      · classifier = f"-{classifier}" if classifier else ""           # 原样
      · f"{base_url}/{gPath}/{a}/{v}/{a}-{v}{classifier}.{type}"     # 直接插值
  → 下载器（urllib/requests/curl/Maven）
```

关键事实：**purl 中合法的 percent-encoding 会在解析时被还原成原始字符**。因此外部清单即使把 `/`、`.`、`?`、`#` 编码成 `%2F`、`%2E`、`%3F`、`%23`，到达拼接点时仍是危险原字符；针对**原始 purl 文本**做的 `../` 关键字检查可以被编码轻易绕过。代码随后既不 `quote` 路径段，也不做 dot-segment 归一化或「结果路径必须仍在版本目录下」的断言。

### 4.2 三类越界，均已实测

#### (a) 路径穿越：`classifier` / `type` 注入 `/` 与 `..`

用本仓库代码生成衍生 URL，再按 RFC 3986 / `posixpath.normpath` 解析 dot-segment（`expected_dir = /<rootPath>/<groupPath>/<a>/<v>`）：

| 外部清单中的 qualifier 值（purl 写法 → 解析后） | 衍生路径（raw） | 归一化后路径 | 是否仍在 `…/<a>/<v>/` 内 |
|---|---|---|---|
| `classifier=../../../../etc` | `/maven2/org/example/foo/1.0/foo-1.0-../../../../etc.jar` | `/maven2/org/example/etc.jar` | **否**（逃出版本目录与构件目录，落到 group 路径层） |
| `classifier=x/../../../../foo-1.0` | `/maven2/org/example/foo/1.0/foo-1.0-x/../../../../foo-1.0.jar` | `/maven2/org/foo-1.0.jar` | **否**（落到 `org/` 层） |
| `type=jar/../../../../../../etc/passwd` | `/maven2/org/example/foo/1.0/foo-1.0.jar/../../../../../../etc/passwd` | `/etc/passwd` | **否**（逃出 Maven 仓库根前缀，到达 URL 路径根） |
| `classifier=sources%2F..%2F..%2Fevil` → `sources/../../evil` | `/maven2/org/example/foo/1.0/foo-1.0-sources/../../evil.jar` | `/maven2/org/example/foo/evil.jar` | **否**（逃出版本目录） |
| `repository_url=https://host/maven2/../../evil` | `/maven2/../../evil/org/example/foo/1.0/foo-1.0.jar` | `/evil/org/example/foo/1.0/foo-1.0.jar` | **否**（逃出声明的 `/maven2` 根，落到同主机 `/evil`） |

传输层证据：本地 loopback HTTP 服务 + 标准库 `urllib.request.urlopen` 调用当前 `get_download_url()`，服务端记录到的**原始请求目标**为

```text
/maven2/org/example/foo/1.0/foo-1.0-../../../../etc.jar            # dot 段原样发送
/maven2/org/example/foo/1.0/foo-1.0.jar/../../../../../../etc/passwd
/maven2//org/example/foo/1.0/foo-1.0.jar                          # 双斜杠原样
```

即 Python 下载器不会替调用方归一化；`curl` 默认会在客户端折叠 dot 段（实测穿越串被归一到 `/maven2/org/example/org/apache/commons/...` 后请求，仍 **404**），`curl --path-as-is` 则原样发送（同样 **404**）；Maven Central 对这些路径均返回 404。对内部私服而言，结果取决于其 HTTP 栈/反代的归一化，但**推算出的地址本身已经不是「预期构件目录下的构件地址」**；若下游工具还按 URL 路径写本地文件，`..` 同样可能造成磁盘路径穿越。

#### (b) 分隔符注入：`?` 与 `#`

| purl 中的写法 | 解析后 qualifier 值 | 当前衍生 URL 的结构 | 实际请求目标 |
|---|---|---|---|
| `classifier=sources%3Fevil%3D1` | `sources?evil=1` | `…/foo-1.0-sources?evil=1.jar` | path=`…/foo-1.0-sources`，query=`evil=1.jar`（坐标后的 `.jar` 被吞进 query）→ Central 实测 **404**；loopback 原始行 `…/foo-1.0-sources?evil=1.jar` |
| `classifier=sources%23evil` | `sources#evil` | `…/foo-1.0-sources#evil.jar` | `#` 之后是 fragment，HTTP 客户端不发送；请求 path 截断为 `…/foo-1.0-sources` → **404**；loopback 记录 `/…/foo-1.0-sources` |
| `repository_url=https://host/maven2?x=1` | 同左（`?` 在 purl query 组件内属于 qualifier 值） | `https://host/maven2?x=1/org/example/foo/1.0/foo-1.0.jar` | path 仅 `/maven2`，其余全部成为 query → loopback 原始行 `/maven2?x=1/org/.../foo-1.0.jar`，等价于请求仓库根查询串 → 私服必然无法定位构件 |

#### (c) 仓库根替换与权威注入：`repository_url` 是完整 URL 且原样作为 base

- `repository_url=https://attacker.example/maven2` → 下载地址直接变成 `https://attacker.example/maven2/org/example/foo/1.0/foo-1.0.jar`：**目标主机被外部清单完全控制**。在隔离构建网中通常 DNS/连接失败（表现为取件失败），但如果 SBOM 来源不可信、构建机存在出网路径或旁网可达，这就是构件来源重定向（拉取攻击者控制的「Maven 布局」构件），属于供应链风险；即便只允许内网，也可被用来构造指向其他内部 HTTP 服务的请求。
- `repository_url=https://maven-mirror.internal@attacker.example/maven2`：`urlsplit` 后的 netloc 是 `maven-mirror.internal@attacker.example`（userinfo=`maven-mirror.internal`，主机=`attacker.example`），字符串里看似「内部镜像」，实际连接的是攻击者主机——基于字符串前缀做白名单判断会被绕过。
- `repository_url=https://maven-mirror.internal/maven2/../../evil`：主机不变但路径根被 dot-segment 带出 `/maven2` 前缀（见 4.2(a) 末行），可访问同主机上不属于 Maven 仓库的路径。

### 4.3 判定

**限定符取值能够把推算地址引到预期构件目录之外**，且有三条独立路径：

1. 经 `classifier`/`type` 的路径段注入，逃出 `<versionDir>`（乃至仓库根路径前缀）；
2. 经 `?`/`#` 注入改变请求的 query/fragment，使请求目标不再是构件文件；
3. 经 `repository_url` 整体替换 base（含 userinfo 混淆与路径穿越），逃出约定的仓库根甚至目标主机。

坐标本身（`namespace`/`name`/`version`）只决定前缀，而所有不可信插值点都在「根」与「最终文件名」两处，当前实现没有任何边界强制。规范允许 qualifier 值含任意 Unicode 且要求 percent-encoding，而解析器与拼接器之间缺少「解码后重新安全编码 + 结构校验」的环节，是上述问题的根因。

---

## 5. 加固与离线流水线处置建议

以下为诊断给出的处置规则（本次任务要求产出诊断文档，未改动 `src/` 代码；如需，可按此在 `purl2url.py` 中实现并补测试）：

1. **根由环境决定，不轻信清单**：隔离构建流水线用配置的内部镜像根作为唯一取件 base（对应 Maven `settings.xml` mirror）。若要尊重 `repository_url`，先 `urlsplit` 并要求 `scheme ∈ {http, https}`、`hostname` 命中镜像主机白名单（用 `parts.hostname` 而非字符串包含判断，防 userinfo 混淆），路径取 `parts.path.rstrip("/")` 作为 root path；不满足则拒绝或回退配置根并标注 `root_overridden`。
2. **根与路径段统一规范化、安全转义**：`base = base.rstrip("/")`；groupId 按 `.` 分段、每个坐标段与 qualifier 段用 `urllib.parse.quote(seg, safe="")` 重新编码（`.`/`-`/`_`/`~` 会被保留），杜绝空格、`/`、`?`、`#` 裸字符进入 URL。
3. **限定符白名单**：`classifier` 与 `type` 限定为 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`，显式拒绝 `.`、`..`、含 `/`/`\`/`?`/`#`/`@` 的值；对标准值可做小写归一（`sources`/`javadoc`/`tests` 与常见扩展名），自定义值保留原样并标注待核验。
4. **type → 扩展名映射表**：内置 §1 表中的 handler 映射（`bundle/ejb/ejb-client/maven-plugin/test-jar → jar` 等）；未知 `type` 按直接扩展名处理但标注 `type_unmapped`。
5. **拼接后做前缀断言**：对最终 path 做 RFC 3986 dot-segment 归一化（或 `posixpath.normpath`），断言其以归一化后的 `<rootPath>/<groupPath>/<name>/<version>/` 为前缀，且文件名匹配 `^<re.escape(name)>-<re.escape(version)>(-<classifier>)?\.<ext>$`；失败返回 `unsafe_rejected`/`ambiguous`，不发起请求。
6. **歧义不猜测**：`type=pom&classifier=...`、缺 type 的分类构件等情况输出候选集合或 `metadata_required`，优先抓取固定路径的 `*.pom` 与 `maven-metadata.xml` 消解；SNAPSHOT 一律走 metadata 解析时间戳文件名。
7. **优先使用清单中的外部精确地址**：当 purl 带 `download_url`/`file_name`/`checksum` 时，以其为取件与校验依据，离线推算 URL 仅用于交叉核对（注意当前 `get_download_url()` 对 maven 完整坐标会让路由推算覆盖 `download_url`，见 M11）。
8. **把 404 当数据质量信号**：对镜像的 `HEAD` 核验结果连同 purl、推得 URL、状态等级写入诊断队列；在隔离环境中维护可离线查询的镜像索引（仓库目录清单/metadata 快照），让「存在性」与「快照解析」不必在构建时实时访问公网。

参考的安全拼接骨架（示意）：

```python
import posixpath, re
from urllib.parse import urlsplit, urlunsplit, quote
from packageurl import PackageURL

SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
TYPE_TO_EXT = {"jar": "jar", "pom": "pom", "war": "war", "ear": "ear", "rar": "rar",
               "aar": "aar", "zip": "zip", "tar.gz": "tar.gz", "dll": "dll", "so": "so",
               "ejb": "jar", "ejb-client": "jar", "maven-plugin": "jar",
               "test-jar": "jar", "bundle": "jar"}

def derive_maven_artifact(purl_str, mirror_root, allowed_hosts=None):
    p = PackageURL.from_string(purl_str)
    q = p.qualifiers or {}
    if not (p.namespace and p.name and p.version):
        raise ValueError("maven purl requires namespace/groupId, name/artifactId, version")

    # 1) 根：离线构建以配置的内网镜像为准；清单 repository_url 仅在白名单内作为根
    root = mirror_root or q.get("repository_url")
    u = urlsplit(root)
    if u.scheme not in ("http", "https") or not u.netloc:
        raise ValueError(f"invalid maven repository root: {root!r}")
    if allowed_hosts and u.hostname not in allowed_hosts:
        root, u = mirror_root, urlsplit(mirror_root)
    root_path = u.path.rstrip("/")

    # 2) 坐标段安全编码
    gpath = "/".join(quote(s, safe="") for s in p.namespace.split("."))
    name, version = quote(p.name, safe=""), quote(p.version, safe="")
    version_dir = f"{root_path}/{gpath}/{name}/{version}"

    # 3) classifier / type 校验与映射
    c = q.get("classifier")
    if c is not None:
        if not SEG_RE.fullmatch(c) or c in (".", ".."):
            raise ValueError(f"unsafe classifier: {c!r}")
        cseg = "-" + quote(c, safe="")
    else:
        cseg = ""
    mtype = q.get("type", "jar")
    if not SEG_RE.fullmatch(mtype):
        raise ValueError(f"unsafe type: {mtype!r}")
    ext = TYPE_TO_EXT.get(mtype, mtype)

    # 4) 拼接、归一化、前缀断言
    raw_path = f"{version_dir}/{name}-{version}{cseg}.{ext}"
    norm_path = posixpath.normpath(raw_path)
    if not norm_path.startswith(version_dir + "/"):
        raise ValueError("derived path escapes the artifact version directory")
    return urlunsplit((u.scheme, u.netloc, norm_path, "", ""))
```

---

## 6. 验证记录与证据索引

探针脚本（工作区 `tmp/`，gitignored）：

- `tmp/probe_maven.py`：对 30+ 个规范示例、内网镜像根形态、限定符冲突、大小写、编码与注入用例调用当前 `get_repo_url()`/`get_download_url()`，并打印 `urlsplit` 与 `posixpath.normpath` 结果。
- `tmp/probe_roundtrip.py`：对真实 Central 文件 URL 跑 `url2purl.url2purl()` 再 `purl2url.get_download_url(str(purl))`，证实 `dll`/`so` 的 type 丢失与往返断裂。
- `tmp/probe_loopback.py`：本地 HTTP 服务捕获 `urllib` 对畸形衍生 URL 的原始请求目标。

对真实 Maven 仓库的核验（`curl`，2026-12-07）：

| 核验项 | 结果 |
|---|---|
| `https://repo1.maven.org/maven2/net/sf/jacob-project/jacob/1.14.3/` 目录 | 存在 `jacob-1.14.3-x86.dll`、`jacob-1.14.3-x64.dll`、`-sources.jar`、`-javadoc.jar`、`.jar`、`.pom` |
| `…/jacob-1.14.3-x86.dll` | HTTP 200 |
| `https://repo1.maven.org/maven2/org/apache/xmlgraphics/batik-anim/1.9.1/` 目录 | 仅 `batik-anim-1.9.1.jar/.pom/-sources.jar/-javadoc.jar`（及 asc） |
| `…/batik-anim-1.9.1-dist.zip` | HTTP 404（M10） |
| `…/commons-io/1.3.2/commons-io-1.3.2.jar` 单斜杠 vs `maven2//org/…` 双斜杠 | 单斜杠 **200**；双斜杠在 `repo1.maven.org` 与 `repo.maven.apache.org` 两个主机均 **404**（M1） |
| `…/commons-io-1.3.2-sources.pom` | 404（M2） |
| `…/org/apache/felix/org.apache.felix.framework/7.0.5/org.apache.felix.framework-7.0.5.pom` | `<packaging>bundle</packaging>`；`-7.0.5.jar` 200，`-7.0.5.bundle` 404（M3） |
| `…/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0-tests.jar` | 200；`…-tests.test-jar` 404（M3） |
| `https://repository.apache.org/content/repositories/snapshots/org/apache/maven/plugins/maven-jar-plugin/3.5.2-SNAPSHOT/maven-metadata.xml` | 映射 `3.5.2-SNAPSHOT → 3.5.2-20261202.052231-35`（pom/jar） |
| 同目录列表 | 只有时间戳命名的 `maven-jar-plugin-3.5.2-20261202.052231-35.jar/.pom` 与 metadata（M6） |
| 穿越/查询注入构造 URL（Central） | 默认归一化与 `--path-as-is` 均 404；`…/foo-1.0-sources?evil=1.jar` 404（§4.2） |
| 仓库自带测试 | `PYTHONPATH=src python3 -m pytest tests/ -q` → **985 passed** |

**总评**：当前推算对「坐标完整、限定符取值规范且为常见组合、`repository_url` 是不带尾斜杠/查询的可信仓库根」的快乐路径是正确的，这也是现有测试覆盖的范围；但在隔离私服场景中，外部 SBOM 的限定符取值不可信、且离线无法核验存在性与快照解析，直接把模板输出当作取件地址会稳定产生 404/错文件，并存在路径穿越与仓库重定向的注入面。按 §5 增加根托管、字符白名单与重编码、handler 映射、归一化前缀断言、歧义/元数据标注与镜像核验后，才能把「坐标可确定的部分」做成确定地址，把「离线不可确定的部分」如实降级为待核验/待解析项。

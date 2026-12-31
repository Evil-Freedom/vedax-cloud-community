# 第三方依赖与归属

本候选只分发项目源码和文档。基础服务依赖主机的 CPython 3.11、SQLite 与 TLS 库。Web 无需安装 npm 包，Android 使用系统 WebView。构建需要 Node.js，Android 另需 JDK 与 Android SDK。构建工具、解释器、系统库、字库、证书包、模型和第三方 wheel 均未打包。

下列 35 个可选依赖覆盖本次 Windows x64、CPython 3.11 验证环境。点击项目名可查看对应版本。`requirements-agent-win.lock` 固定了发行包的哈希。每项路径指向原 wheel 内的授权文件，安装后请保留这些文件。

| 包 | 版本 | SPDX | 原包内的授权与归属文件 |
| --- | --- | --- | --- |
| [agno](https://pypi.org/project/agno/3.2.1/) | 3.2.1 | Apache-2.0 | `agno-3.2.1.dist-info/licenses/LICENSE` |
| [agnoctl](https://pypi.org/project/agnoctl/0.2.1/) | 0.2.1 | Apache-2.0 | `agnoctl-0.2.1.dist-info/licenses/LICENSE` |
| [aiosqlite](https://pypi.org/project/aiosqlite/0.22.1/) | 0.22.1 | MIT | `aiosqlite-0.22.1.dist-info/licenses/LICENSE` |
| [annotated-doc](https://pypi.org/project/annotated-doc/0.0.7/) | 0.0.7 | MIT | `annotated_doc-0.0.7.dist-info/licenses/LICENSE` |
| [annotated-types](https://pypi.org/project/annotated-types/0.8.0/) | 0.8.0 | MIT | `annotated_types-0.8.0.dist-info/licenses/LICENSE` |
| [anyio](https://pypi.org/project/anyio/4.15.1/) | 4.15.1 | MIT | `anyio-4.15.1.dist-info/licenses/LICENSE` |
| [certifi](https://pypi.org/project/certifi/2026.7.22/) | 2026.7.22 | MPL-2.0 | `certifi-2026.7.22.dist-info/licenses/LICENSE` |
| [colorama](https://pypi.org/project/colorama/0.4.6/) | 0.4.6 | BSD-3-Clause | `colorama-0.4.6.dist-info/licenses/LICENSE.txt` |
| [docstring-parser](https://pypi.org/project/docstring-parser/0.18.0/) | 0.18.0 | MIT | `docstring_parser-0.18.0.dist-info/licenses/LICENSE.md` |
| [greenlet](https://pypi.org/project/greenlet/3.5.6/) | 3.5.6 | MIT AND PSF-2.0 | `greenlet-3.5.6.dist-info/licenses/LICENSE`，`greenlet-3.5.6.dist-info/licenses/LICENSE.PSF` |
| [h11](https://pypi.org/project/h11/0.16.0/) | 0.16.0 | MIT | `h11-0.16.0.dist-info/licenses/LICENSE.txt` |
| [h2](https://pypi.org/project/h2/4.1.0/) | 4.1.0 | MIT | `h2-4.1.0.dist-info/LICENSE` |
| [hpack](https://pypi.org/project/hpack/4.2.0/) | 4.2.0 | MIT | `hpack-4.2.0.dist-info/licenses/LICENSE` |
| [httpcore](https://pypi.org/project/httpcore/1.0.9/) | 1.0.9 | BSD-3-Clause | `httpcore-1.0.9.dist-info/licenses/LICENSE.md` |
| [httpx](https://pypi.org/project/httpx/0.28.1/) | 0.28.1 | BSD-3-Clause | `httpx-0.28.1.dist-info/licenses/LICENSE.md` |
| [hyperframe](https://pypi.org/project/hyperframe/6.0.1/) | 6.0.1 | MIT | `hyperframe-6.0.1.dist-info/LICENSE` |
| [idna](https://pypi.org/project/idna/3.20/) | 3.20 | BSD-3-Clause | `idna-3.20.dist-info/licenses/LICENSE.md` |
| [markdown-it-py](https://pypi.org/project/markdown-it-py/4.3.0/) | 4.3.0 | MIT | `markdown_it_py-4.3.0.dist-info/licenses/LICENSE`，`markdown_it_py-4.3.0.dist-info/licenses/LICENSE.markdown-it` |
| [mdurl](https://pypi.org/project/mdurl/0.1.2/) | 0.1.2 | MIT | `mdurl-0.1.2.dist-info/LICENSE` |
| [packaging](https://pypi.org/project/packaging/26.3/) | 26.3 | Apache-2.0 OR BSD-2-Clause | `packaging-26.3.dist-info/licenses/LICENSE`，`packaging-26.3.dist-info/licenses/LICENSE.APACHE`，`packaging-26.3.dist-info/licenses/LICENSE.BSD` |
| [prompt-toolkit](https://pypi.org/project/prompt-toolkit/3.0.53/) | 3.0.53 | BSD-3-Clause | `prompt_toolkit-3.0.53.dist-info/licenses/AUTHORS.rst`，`prompt_toolkit-3.0.53.dist-info/licenses/LICENSE` |
| [pydantic](https://pypi.org/project/pydantic/2.14.1/) | 2.14.1 | MIT | `pydantic-2.14.1.dist-info/licenses/LICENSE` |
| [pydantic-core](https://pypi.org/project/pydantic-core/2.50.1/) | 2.50.1 | MIT | `pydantic_core-2.50.1.dist-info/licenses/LICENSE` |
| [pydantic-settings](https://pypi.org/project/pydantic-settings/2.16.1/) | 2.16.1 | MIT | `pydantic_settings-2.16.1.dist-info/licenses/LICENSE` |
| [pygments](https://pypi.org/project/pygments/2.21.0/) | 2.21.0 | BSD-2-Clause | `pygments-2.21.0.dist-info/licenses/AUTHORS`，`pygments-2.21.0.dist-info/licenses/LICENSE` |
| [python-dotenv](https://pypi.org/project/python-dotenv/1.2.4/) | 1.2.4 | BSD-3-Clause | `python_dotenv-1.2.4.dist-info/licenses/LICENSE` |
| [pyyaml](https://pypi.org/project/pyyaml/6.0.3/) | 6.0.3 | MIT | `pyyaml-6.0.3.dist-info/licenses/LICENSE` |
| [questionary](https://pypi.org/project/questionary/2.1.1/) | 2.1.1 | MIT | `questionary-2.1.1.dist-info/LICENSE`，`questionary-2.1.1.dist-info/NOTICE` |
| [rich](https://pypi.org/project/rich/15.0.0/) | 15.0.0 | MIT | `rich-15.0.0.dist-info/licenses/LICENSE` |
| [shellingham](https://pypi.org/project/shellingham/1.5.4/) | 1.5.4 | ISC | `shellingham-1.5.4.dist-info/LICENSE` |
| [sqlalchemy](https://pypi.org/project/sqlalchemy/2.1.6/) | 2.1.6 | MIT | `sqlalchemy-2.1.6.dist-info/licenses/AUTHORS`，`sqlalchemy-2.1.6.dist-info/licenses/LICENSE` |
| [typer](https://pypi.org/project/typer/0.29.2/) | 0.29.2 | MIT AND BSD-3-Clause | `typer-0.29.2.dist-info/licenses/LICENSE`，`typer/_click/LICENSE.txt` |
| [typing-extensions](https://pypi.org/project/typing-extensions/4.16.0/) | 4.16.0 | PSF-2.0 | `typing_extensions-4.16.0.dist-info/licenses/LICENSE` |
| [typing-inspection](https://pypi.org/project/typing-inspection/0.4.4/) | 0.4.4 | MIT | `typing_inspection-0.4.4.dist-info/licenses/LICENSE` |
| [wcwidth](https://pypi.org/project/wcwidth/0.8.2/) | 0.8.2 | MIT | `wcwidth-0.8.2.dist-info/licenses/LICENSE` |

## 二次分发前的检查

- Questionary 的 NOTICE 还列出 PyInquirer、whaaaaat 等归属。Typer 中的 Click 派生代码保留独立的 BSD 声明，markdown-it-py 和 mdurl 含上游许可。
- Greenlet 同时携带 Python 许可和 MIT 文本。Packaging 提供两种许可。Certifi 携带 Mozilla 根证书集的许可说明。
- 如将任何依赖、容器、二进制或模型一起分发，先重新核对目标平台对应的完整依赖、原版权声明、NOTICE、修改说明与源代码提供义务。此清单不构成对上述组件的再许可。

本项目的原创部分采用 [AGPL-3.0-only](LICENSE)。以上依赖继续适用各自的许可证。

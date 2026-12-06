# 分析脚本

依赖：`pip install pyelftools capstone`（Python ≥ 3.10）。所有脚本的第一个参数都是解包后的 `payload.bin`，除非特别说明。

| 脚本 | 用法 | 作用 |
| --- | --- | --- |
| `unpack.sh` | `./unpack.sh Nian_3.0-16.sh payload.bin` | 从 `.sh` 第 511 字节起解 gzip，得到 `payload.bin` |
| `phdr.py` | `python phdr.py payload.bin` | 打印程序头，确定 `file_off ↔ vaddr` 映射 |
| `elfinfo2.py` | `python elfinfo2.py payload.bin` | 节表、动态符号、导入库 |
| `elfinfo.py` | `python elfinfo.py payload.bin` | 精简 ELF 头/段信息 |
| `funcs.py` | `python funcs.py payload.bin` | 解析 `.eh_frame_hdr` 得函数边界 → `extract/funcs.tsv` |
| `strrefs.py` | `python strrefs.py payload.bin` | 扫描 `ADRP+ADD/LDR` 字符串引用 → `extract/fn_strings.tsv` |
| `calls.py` | `python calls.py payload.bin 0xDF9F0 0xEEA2C` | 区间内 `BL`/`BLR` 统计 + 字符串引用 |
| `callsite.py` | `python callsite.py payload.bin 0xDF9F0 0xEEA2C 0xD7448 4` | 列出每个 `bl` 前 4 条指令 |
| `rdgraph.py` | `python rdgraph.py payload.bin 0xDF9F0 0xEEA2C` | 重建内存读链 → `extract/readgraph.txt` |
| `graphstat.py` | `python graphstat.py extract/readgraph.txt` | 读链根/字段偏移直方图 |
| `refscan.py` | `python refscan.py payload.bin 0x1E94E08` | 找对任意地址的引用 |
| `bytesearch.py` | `python bytesearch.py payload.bin 1F8B08` | 全文件字节模式搜索 |
| `strings.py` | `python strings.py payload.bin` | 提取 ASCII ≥ 6 → `extract/strings_all.tsv` |
| `strings8.py` | `python strings8.py payload.bin` | 提取 UTF-8/中文串 |
| `entropy.py` | `python entropy.py payload.bin` | 分段熵（找加密/压缩区） |
| `mapclass.py` | `python mapclass.py payload.bin` | 4K/128K 块分类（代码/字符串/加密/资源） |
| `hexprobe.py` | `python hexprobe.py payload.bin 0x1E20000 512` | 关键区 hexdump + magic 扫描 |
| `zipfind.py` | `python zipfind.py payload.bin` | 定位内嵌 ZIP（APK）结构 |
| `pngscan.py` | `python pngscan.py payload.bin` | 校验 PNG 并生成 `extract/pngs.json` |
| `report_assets.py` | `python report_assets.py payload.bin` | PNG/GIF 统计、字体名解析 → `report_assets/` |
| `fontmeta.py` | `python fontmeta.py payload.bin out.txt` | 解析内嵌 TTF 的 `name` 表与表目录 |
| `make_assets.py` | `python make_assets.py payload.bin` | 生成头像/图标拼图与 GIF 样本 |
| `parsecjkfont.py` | `python parsecjkfont.py payload.bin` | 早期字体探测（保留作过程记录） |
| `kw.py` / `kws.py` | `python kw.py extract/strings_all.tsv` | 关键字统计 |
| `strindex.py` | `python strindex.py payload.bin` | 全 `.text` 扫 `ADRP+ADD` 字符串引用（`add` 同寄存器延续、其他指令写该寄存器即失效）→ `extract/strindex.{json,tsv}`，874 串 / 130 函数 |
| `tracefn.py` | `python tracefn.py 0xDF9F0 [end] [-o out.txt]` | 按地址顺序打印函数内 `bl/blr/str/strp` 与字符串字面量（含中文），用于还原文案与调用流 |
| `pchains.py` | `python pchains.py extract/hr/df9f0.c extract/hr/df9f0_chains.txt` | 从伪代码正则还原 `*[il2cpp_bss+0x... +0x...]` 形式的指针链 |
| `hr_dump.py` | `HR_DUMP_ARGS="outdir 0xDF9F0,0xF66F0" idat64 -A -S tools/hr_dump.py payload.bin` | 无头 Hex-Rays 批量导伪代码（`<addr>.c` + `index.tsv`），绕过 MCP/GUI 的等待超时 |
| `skel.py` | `python skel.py extract/hr/f1e64.c` | 按字符串字面量给伪代码分段并列段内调用序列（中文不可见时无效，仅辅助） |
| `build_repo.py` | `python build_repo.py` | 把 `docs/`、`assets/`、`tools/` 组装成发布仓库 |

## 约定

- 所有地址默认是**虚拟地址**；`payload.bin` 的 `LOAD#1` 段中 `file_off == vaddr`，`LOAD#2` 段中 `file_off = vaddr - 0x4000`。
- `extract/` 是脚本输出目录，不入库。

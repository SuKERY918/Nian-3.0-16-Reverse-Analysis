# Nian 3.0-16 深度逆向分析报告 · 概览

> 分析对象：`Nian_3.0-16.sh`（27,345,955 字节）
> SHA256：`6856FBADF62517EB76F57C26A656AAAC14CBEDE70A91A09F07C1D8ADAE4DD746`
> MD5：`561984AEDEB6CC486B98FA2CEBF075B8`
> 分析日期：2026-12-05
> 分析方式：静态逆向（IDA Pro / capstone / pyelftools / jadx）+ 自建结构化提取工具

---

## 结论摘要

`Nian_3.0-16.sh` 不是脚本，而是一个 **单文件自解压的 Android 原生外挂（游戏作弊）载荷**。首行是 QQ 频道引流注释，第 2 行是 510 字节的 loader，其后 27 MB 为 gzip 压缩的 AArch64 PIE ELF（解压后 34,093,792 字节）。loader 的落地策略具有明确的反取证意图：随机选择 `/data/` 下一级目录、用 `date+sha256+base64` 生成随机文件名、落地即 `chmod 700`、后台 `sleep 5` 后 `rm -fr` 自删，并把固定握手串 `9sB2nQ7vG4dK8mP5` 作为 argv[1] 传入。

解出的 ELF 是一个 **针对《王者荣耀》（`com.tencent.tmgp.sgame`）的悬浮窗外挂框架**：

- **渲染**：Dear ImGui 1.92.0 WIP（19191），`imgui_impl_android` + OpenGL3 / Vulkan 双后端，通过反射 `libgui.so`（SurfaceComposerClient / SurfaceControl / Transaction）自绘悬浮窗，非 Activity、非 Xposed。
- **特权**：以 `app_process` 方式运行，通过 8 种内核/节点驱动（KMA、橘子、Dev、hook、TwT、LinYu、天堂、时间）读取/写入游戏进程内存，实现 ESP、自瞄、自动技能等作弊功能。
- **变现**：卡密授权 + TG/QQ 群验证 + 在线共享配置（`getpz.php`/`delpz.php`）+ 视角共享服务器（WebSocket），并内嵌 27 MB 级资源（560 张 PNG，含 112 张英雄头像与 252 张 128×128 图标；10.7 MB 中文字体）与带签名的输入法桥 APK。
- **防护/规避**：字符串运行时解密、OLLVM 控制流平坦化、单实例抽象 socket、防截屏（窗口 secure 标志）、隐藏辅助进程 / 隐藏 GPU 节点、随机 uinput 设备名、终端环境检测、落地自删。

**判定**：这是一款商业化、持续运营、具备内核级读写能力与反检测设计的移动游戏外挂。除作弊功能本身外，它还有两处独立的法律风险：**字体授权**——内嵌的 `AaMINIXKA / Aamini小可爱` 字体在家族名与许可证字段中明确标注"非商业使用（Non-Commercial Use）"，却被打包进付费商业软件；**游戏数据**——大量硬编码《王者荣耀》内存结构与偏移，属未授权使用他人计算机程序数据。

---

## 报告结构

| 文件 | 内容 |
| --- | --- |
| [01_投递与自解压](docs/01_投递与自解压.md) | loader 源码级拆解、落地/自删流程、argv 约定 |
| [02_二进制结构](docs/02_二进制结构.md) | ELF 段布局、编译器指纹（OLLVM）、函数边界统计、资源区地图 |
| [03_启动与渲染](docs/03_启动与渲染.md) | main 流程、单实例锁、SurfaceFlinger 悬浮窗、ImGui 集成、帧循环 |
| [04_鉴权与网络](docs/04_鉴权与网络.md) | 卡密登录、心跳、共享配置、视角共享、字符串解密器、HTTP/WS 协议 |
| [05_驱动体系](docs/05_驱动体系.md) | 8 种驱动、`/dev` 节点发现、ioctl 协议、内存读写原语、进程/GPU 隐藏 |
| [06_游戏内存模型](docs/06_游戏内存模型.md) | libGameCore/libil2cpp bss 根、读取链重建、实体结构推断、maps 分类器 |
| [07_功能矩阵](docs/07_功能矩阵.md) | ESP/自瞄/自动技能/上帝视角/无CD/炸水晶 等功能与对应实现路径 |
| [08_触摸与输入桥](docs/08_触摸与输入桥.md) | uinput 虚拟多点触控、evdev 读取、内嵌 IME APK 协议、区域捕获 |
| [09_UI与配置体系](docs/09_UI与配置体系.md) | 页面树、120+ 配置项全表、颜色/英雄配置格式 |
| [10_反检测与对抗](docs/10_反检测与对抗.md) | 防截屏、隐藏进程/GPU、终端检测、设备指纹、随机化 |
| [11_内嵌资源](docs/11_内嵌资源.md) | 560 张 PNG、GIF、AaMINIXKA 字体、skui.android.imehelper APK |
| [12_IOC与检测建议](docs/12_IOC与检测建议.md) | 文件/网络/主机/行为四类 IOC、检测规则建议 |
| [13_函数索引](docs/13_函数索引.md) | 已定位并命名函数的地址表 |
| [14_分析方法](docs/14_分析方法.md) | 自建工具链说明与复现步骤 |
| [15_字符串解密全集](docs/15_字符串解密全集.md) | 532 个惰性对象全量还原、43 个通用解密器、202 条明文 |
| [16_OLLVM控制流还原](docs/16_OLLVM控制流还原.md) | 9,943 个 `br` 的去平坦化：编码指针/跳转表/补丁方案、61 个函数 6,086 个站点还原、`sub_310424` 反编译（6,225 处补丁；`--strict` 等价版 5,804 处、20 次 trial 轨迹一致） |

## 仓库结构

```
.
├── README.md                 本文件
├── docs/                     16 章分析报告（01–16）
├── assets/                   报告配图（拼图、GIF、字体元数据）
├── tools/                    逆向分析脚本（解包/函数边界/引用扫描/读图重建/资源提取/OLLVM 还原）
└── samples/                  原始样本 + 说明
```

配图说明：

- `assets/avatars_108.png`：112 张 108×108 英雄头像拼图（版权归腾讯/天美，仅作分析示意）
- `assets/icons_128.png`、`assets/icons_93.png`：图标资源拼图
- `assets/loading_anim.gif`：内嵌 400×97 GIF 动画（52 帧）
- `assets/font_metadata.txt`：内嵌字体的 `name` 表与结构元数据（不随仓库分发字体本体）
- 内嵌 APK `skui.android.imehelper`（37,199 字节）不单独分发，可从样本中按偏移提取

## 原始样本

原始文件原样随仓库发布，未做任何修改：

- 路径：`samples/Nian_3.0-16.sh`
- 大小：27,345,955 字节
- SHA256：`6856FBADF62517EB76F57C26A656AAAC14CBEDE70A91A09F07C1D8ADAE4DD746`
- MD5：`561984AEDEB6CC486B98FA2CEBF075B8`

> GitHub 对单文件限制 100 MB，本样本 26 MB，可直接下载。

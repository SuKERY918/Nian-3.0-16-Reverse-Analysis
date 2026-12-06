# 12 · IOC 与检测建议

## 12.1 文件级 IOC

| 类型 | 值 |
| --- | --- |
| 文件名 | `Nian_3.0-16.sh`（同族：`Nian_<版本>-<构建>.sh`） |
| SHA256 | `6856fbadf62517eb76f57c26a656aaac14cbedE70a91a09f07c1d8adae4dd746` |
| MD5 | `561984aedeb6cc486b98fa2cebf075b8` |
| 大小 | 27,345,955 字节 |
| 载荷 SHA256 | `2ac50f042f082f66cd2bb6fae7ee8f10e4d531575f8746f8d9f9ea0c5a95fcee` |
| 载荷 MD5 | `203751b51f4dcf64f34f37a4365372b9` |
| 内嵌 APK SHA1（证书） | `EB:60:6E:9C:B6:3C:CD:B2:DF:EF:5C:57:8F:85:34:FC:CC:7B:19:54` |
| 内嵌 APK 包名 | `skui.android.imehelper` |
| 内嵌 APK 证书 CN | `SKUI Temporary Input Bridge` |

**结构性特征**（比哈希更耐久）：

- 第 1 行为 `#频道 @Mo_Nian_Li`。
- 第 2 行含 `sed -n "$((LINENO+1)),$ p" | gzip -cd` + `rm -fr` + 固定参数 `9sB2nQ7vG4dK8mP5`。
- 文件偏移 511 处为 gzip magic `1f 8b 08`。
- 解压后为 AArch64 ELF，`.comment` 同时含 `Obfuscator-LLVM` 与 `Aking aarch64 OLLVM`。

## 12.2 网络 IOC

| 类型 | 值 | 用途 |
| --- | --- | --- |
| IPv4 | `8.162.15.65` | 心跳 `heart.php`、共享配置 `getpz.php`/`delpz.php` |
| IPv4 | `43.154.254.144` | 视角共享 WebSocket `/ws` |
| 域名 | `wy.llua.cn` | 解密所得，推测鉴权后台 |
| 域名 | `qlogo.cn` / `wx.qlogo.cn` / `thirdqq.qlogo.cn` | QQ 头像获取（三级回退） |
| HTTP 特征 | `app=63134` + `api/?id=ini` / `api/?id=notice` | 初始化 / 公告接口 |
| 凭据 | `ak_9f334eb33f3e32` / `sk_2c1fd2f46bf5aa` | 硬编码对象存储凭据对（见 [15](15_字符串解密全集.md)） |
| URL 短链 | `https://qm.qq.com/q/ISBMulDnau` | QQ 群引流 |
| 社交 | TG `@Mo_Nian_Li`、`@MoNian_z`；QQ 群 `678692136`、`1053677812` | 分发渠道 |
| HTTP 特征 | `POST /heart.php` + `client_id=` + `User-Agent: Mozilla/4.0(compatible)` | 心跳 |
| HTTP 特征 | `POST /getpz.php`、`POST /delpz.php` + `uid=&screen_x=&screen_y=` | 共享配置 |
| WS 特征 | `GET /ws HTTP/1.1` + `Sec-WebSocket-Version: 13` | 视角共享 |

> 注意：`8.162.15.65` / `43.154.254.144` 可能是动态 IP 或 CDN 前置，实际封禁应以"域名 + URI 路径 + 请求体特征"为主。

## 12.3 主机（Android）IOC

| 路径 | 说明 |
| --- | --- |
| `/data/adb/MoNian/` | 总目录 |
| `/data/adb/MoNian/km` | 卡密缓存（也是"后台启动"标志） |
| `/data/adb/MoNian/配置/` | 40+ 配置文件（选项、英雄配置、驱动、IP…） |
| `/data/adb/MoNian/配置/选项` | 固定 24 行 `键=%d`，键名独有：`wsy_地图`、`sy_方框技能`、`解控1..3`、`顶上技能`（见 [09.3](09_UI与配置体系.md)）|
| `/data/adb/MoNian/DEV_<驱动>_KEY` | 驱动密钥 |
| `/data/adb/MoNian/KERN_<驱动>_FALLBACK` | 驱动回退配置 |
| `/data/adb/MoNian/` 下 6 字符字符设备 | Dev/RT_dev 驱动节点 |
| `/data/adb/MoNian/王牌配置/debug` | 调试配置 |
| `/data/user/0/com.tencent.mobileqq/qstore/` | 读取 QQ 头像缓存（`-<QQ号>_97.jpg`） |
| `/dev/asheme/` | 诱饵路径（只出现在分类器中） |
| `/dev/uinput` | 被用于触摸注入（正常系统也会用，需结合设备名特征） |
| `/sdcard/Pictures/N.png` | 外挂截图产物 |

**进程/内核特征**：

- `/proc/net/unix` 出现 `@nian_sf_overlay_lock`（抽象 socket）。
- `dumpsys SurfaceFlinger` 出现层名 `ColorSideGestureLeft_displayId_0`。
- 输入设备列表出现 4–13 字符随机名、VID/PID ∈ `[5,14]`、`INPUT_PROP_DIRECT` 的虚拟触摸屏。
- `ls -l /dev` 出现 6 字符、`crw-------`、`uid=0` 的字符设备（Dev/RT_dev 驱动）。
- 进程通过 `app_process` 启动，`/proc/<pid>/cmdline` 含 `skui.android.imehelper` 或 `--ime-host`。
- `pm list packages` 出现 `skui.android.imehelper`（仅输入桥启用时）。

## 12.4 行为 IOC

1. 浮层窗口在游戏前台时创建 `SurfaceControl` 层，且层名为系统风格字符串。
2. 频繁 `open("/proc/<pid>/maps")` + 按 bss 行匹配 `libGameCore.so`/`libil2cpp.so`。
3. `pidof com.tencent.tmgp.sgame` 高频调用（每帧/每秒）。
4. 对 `/dev/input/event*` 做 `EVIOCGRAB` 独占 → 游戏触摸失效。
5. 向 `/dev/uinput` 写入 `ABS_MT_*` 事件，且设备名为随机串。
6. 对同一目标进程做跨进程 `ioctl` 读写（驱动侧特征）。
7. 监听 localhost 随机端口，首包为 `SKUI K <32hex>`。
8. `popen("/system/bin/curl", …)` 下载头像，stdout 以 `__BHD__` 分隔出 body。
9. 请求 `api/?id=notice` 比较 `version`，低于阈值时弹 `[!] 版本过期` 并引流到频道。
10. 读取 `/data/adb/MoNian/` 下的密钥文件，缺失时打印 `[!] No found Key`。
11. 启动 5 秒内退出（落地自删）的短命进程。
12. 进程启动时 `fopen("/data/adb/MoNian/配置/选项")` 并连续 24 次 `fscanf`；任一开关变化后立即整文件重写（`fopen(...,"w")` + 24 次 `fprintf`），频率与点击同步——可作为强指纹。

## 12.5 YARA 规则（脚本 + ELF）

```yara
rule Nian_Loader_Script
{
    meta:
        author = "reverse-analysis"
        description = "Nian cheat loader shell stub"
    strings:
        $water   = "#频道 @Mo_Nian_Li" ascii
        $stub1   = "sed -n \"$((LINENO+1)),$ p\"" ascii
        $stub2   = "9sB2nQ7vG4dK8mP5" ascii
        $stub3   = "rm -fr \"$zhixilp\"" ascii
        $gzip    = { 1F 8B 08 }
    condition:
        $water and $stub2 and 2 of ($stub1, $stub3, $gzip)
}

rule Nian_Native_Overlay
{
    meta:
        author = "reverse-analysis"
    strings:
        $sock    = "nian_sf_overlay_lock" ascii
        $layer   = "ColorSideGestureLeft_displayId_0" ascii
        $cfg     = "/data/adb/MoNian/" ascii
        $ime     = "skui.android.imehelper" ascii
        $hand    = "SKUI K " ascii
        $drv1    = "KMA 驱动" utf8
        $drv2    = "LinYu 驱动" utf8
        $game    = "com.tencent.tmgp.sgame" ascii
        $font    = "AaMINIXKA" ascii
        $imgui   = "Dear ImGui 1.92.0" ascii
        $ollvm   = "Obfuscator-LLVM" ascii
        $opt1    = "wsy_地图=%d" utf8
        $opt2    = "sy_方框技能=%d" utf8
    condition:
        uint32(0) == 0x464C457F and $sock and $layer and 4 of ($cfg, $drv1, $drv2, $game, $imgui, $ollvm, $opt1, $opt2)
}
```

> ELF 被压缩在 `.sh` 内，第一条规则覆盖分发形态，第二条覆盖解包后的载荷（或内存 dump）。

## 12.6 设备端排查脚本

```bash
#!/system/bin/sh
echo "== Nian 残留检查 =="
ls -la /data/adb/MoNian/ 2>/dev/null && echo "[!] MoNian 配置目录存在"
[ -f /data/adb/MoNian/km ] && echo "[!] 卡密缓存存在"
echo "== 抽象 socket =="
grep -i nian_sf_overlay_lock /proc/net/unix && echo "[!] 外挂正在运行"
echo "== 可疑 /dev 字符设备（6 字符/0600/uid0）=="
ls -l /dev | awk '$1 ~ /^crw-------/ && $3 == "root" && length($NF) == 6 { print }'
echo "== 悬浮层 =="
dumpsys SurfaceFlinger 2>/dev/null | grep -i ColorSideGestureLeft_displayId_0 && echo "[!] 发现伪装层"
echo "== 输入设备 =="
grep -A2 -i "Name=" /proc/bus/input/devices | grep -Ei 'Name="[A-Za-z0-9]{4,13}"'
echo "== 输入桥 APK =="
pm list packages 2>/dev/null | grep skui.android.imehelper
```

## 12.7 对游戏厂商的加固建议（由本样本反推）

1. 检测**跨进程内存访问**：游戏侧定期读自身的 `mincore`/页表统计，或校验敏感的 bss 区 CRC（本外挂每次读取都会进入驱动，游戏无法感知，但可检测"页面被外部读取"导致的统计异常）。
2. 检测**异常视野/相机高度**：上帝视角是服务端最容易抓的作弊，应做相机参数的服务端校验。
3. 检测**决胜条件突变**：炸水晶/锁血属服务端权威数据被本地篡改，回放/对局数据异常即封。
4. 检测**输入源**：真机触摸与 uinput 设备的 `input_event` 在时序/压力值/`BTN_TOOL_FINGER` 序列上有统计差异，可做行为指纹。
5. 检测**并发截屏/录屏**：防截屏开启时玩家无法自证，可作为举报的辅助信号（需谨慎避免误伤）。
6. 与系统侧联动：`/proc/net/unix` 抽象名、`SurfaceFlinger` 层名、`/dev` 隐藏节点，都是**低成本高准确**的封禁依据（需考虑 root 用户误伤）。

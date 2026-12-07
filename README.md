# qimgv（Windows 便携增强版）

基于 [qimgv](https://github.com/easymodo/qimgv) 1.0.2 的 Windows 构建，重点增强归档、游戏素材和视频。上游通用说明见原仓库，这里只写本构建的差异。

## 相比上游多了什么

- **AVIF / JPEG XL**：内置 libavif、libjxl 解码（Qt5 没有这两种插件），不依赖系统解码器
- **游戏素材**：RPG Maker MV `.rpgmvp`、MZ `.png_`、GaxLib `.gax` 加密图片，内存解密、容器只读
- **归档当文件夹**：zip / 7z / xp3 / asar / wolf / rgssad / rgss2a / rgss3a，路径 `游戏.zip!img/a.png`；加密包弹窗要密码；支持嵌套（上限 4 层）
- **归档内的视频**能直接播放、出缩略图（自动解包到 `cache/media`）
- **缩略图缓存上限**：默认 512MB（0 = 不限），超出按 mtime 删到 80%
- **拖放 = 打开**：从资源管理器拖进来只打开，不会复制或移动源文件
- 完整简体中文翻译

## 下载与运行

便携版 zip，解压到任意目录双击 `qimgv.exe`（Windows 10/11 x64，免安装）。

**视频需要外部 mpv**（不随包附带）：设置 → Advanced → “Mpv folder” 指向含 `mpv.exe` + `libmpv-2.dll` 的目录；留空则从 PATH 找。没有 mpv 时视频缩略图自动回退到 PATH 里的 `ffmpeg`，**播放仍然只能用 mpv**。

## 构建

MSYS2 UCRT64 已验证：Qt 5.15、OpenCV、Exiv2、libarchive、liblzma、libavif、libjxl；视频插件另需 mpv 的 `include/mpv` 头文件和 `libmpv.dll.a` 导入库。

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DVIDEO_SUPPORT=ON -DOPENCV_SUPPORT=ON -DAVIF_SUPPORT=ON -DJXL_SUPPORT=ON
cmake --build build --parallel
```

- `AVIF_SUPPORT` / `JXL_SUPPORT`：库缺失只会关掉对应格式，不影响编译
- Windows 的 Qt 插件（`platforms/`、`imageformats/`）和运行库要和 `qimgv.exe` 放在同一层（Windows 只在 exe 目录和 PATH 里找启动时加载的 DLL）

## 支持格式

- 图片：Qt5 原生（png/jpeg/webp/tiff/gif…）+ AVIF / JPEG XL + 上面三种加密容器
- 归档：zip、7z、xp3、asar、wolf、rgssad、rgss2a、rgss3a（只读）
- 视频：mp4 / mkv / webm / avi 等，走 mpv

## 常用快捷键

| 操作 | 按键 |
|---|---|
| 上一张 / 下一张 | ← / →、滚轮 |
| 适应窗口 / 宽度 / 1:1 | 1 / 2 / 3 |
| 全屏 | F / F11 / 双击 |
| 文件夹视图 | Enter / Backspace |
| 设置 | P |
| EXIF 面板 | I |
| 裁剪 / 缩放 | X / R |
| 另存为 | Ctrl+Shift+S |
| 幻灯片 | ~ |

完整列表见 设置 → Controls，可自定义。

## 许可

GPL-3.0，见 [LICENSE](LICENSE)。上游版权归 easymodo 及贡献者。

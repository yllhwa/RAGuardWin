# RAGuardWin

Windows 下的 IPv6 RA Guard：仅放行携带指定前缀的 RA，并清理不合规 IPv6 地址/路由（基于 WinDivert）。

## 构建

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

## 运行（管理员）

```powershell
# 默认允许 2000::/3
RAGuardWin.exe

# 指定前缀
RAGuardWin.exe -p 2001:db8::/32
```

## 参数
- `-p <prefix/len>`：允许的 IPv6 前缀（默认 `2000::/3`）。

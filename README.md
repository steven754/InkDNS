# 墨析 · InkDNS

飞牛 fnOS 原生应用：阿里云云解析管理 + 一键同步。

- 域名列表、解析记录增删改查
- 一键同步：选域名、填子域名和目标 IP（如 PassNAT 穿透节点 IP），自动新增 A 记录、修正不一致的值、
  只处理默认线路的启用记录。没有可用 A 时优先原地更新 CNAME，确认目标 A 生效后才按预览清理多余的 A、CNAME 和 AAAA（会影响 IPv6）。停用记录和其他线路保留。
- 同步接口先调用 preview，确认后将返回的 request 字段和 planId 一同提交给 execute。内容变化或缺少 planId 时返回 409，须重新预览。
- 变更记录
- 设置页内置 RAM 子用户 AccessKey 创建教程（只给云解析 5 个权限）
- AccessKey AES-GCM 加密保存在 NAS 本地，界面只显示掩码
- 仅飞牛管理员、统一网关 Unix socket、无 TCP 端口、无应用密码
- 手机与电脑同一完整界面

## 构建

```bash
GO=~/workspace/tools/go/bin/go packaging/fnos/build.sh
```

产物 `dist/InkDNS-<版本>-x86.fpk` / `-arm.fpk`（未签名，手动安装测试）。
签名构建：`FNPACK_KEY=... FNPACK_CRT=... packaging/fnos/build.sh`。

## 状态

- [x] 0.1.0 原型：记录管理、一键同步、教程、加密存储
- [x] 0.1.1 通用化：一键同步可选任意域名，记住上次选择
- [x] 0.1.2 批量删除：按记录值筛选全选，预览清单二次确认；删除确认改页面内弹窗（已发布）
- [x] 0.1.3 一键同步修复：执行严格按已确认预览（planId 绑定，变化返回 409 须重新预览）；只调整默认线路启用记录，停用/其他线路保留；先确认目标 A 已启用再清理多余 A/CNAME/AAAA，无可用 A 时优先原地更新 CNAME 避免空窗

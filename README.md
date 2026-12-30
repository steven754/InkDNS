# 墨析 · InkDNS

飞牛 fnOS 原生应用：阿里云云解析管理 + 一键同步。

- 域名列表、解析记录增删改查
- 一键同步：选域名、填子域名和目标 IP（如 PassNAT 穿透节点 IP），自动新增 A 记录、修正不一致的值、
  删除冲突的旧 CNAME/AAAA，先预览确认再执行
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
- [x] 0.1.2 批量删除：按记录值筛选全选，预览清单二次确认；删除确认改页面内弹窗
- [ ] 真机验证（需 RAM 子用户 AccessKey）
- [ ] 签名上架

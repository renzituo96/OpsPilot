# SOP-04：宿主机磁盘空间与 Inode 告警排障手册

- **适用告警**：`HostRootDiskLow`
- **故障类别**：`disk`
- **关键词**：磁盘, 空间不足, 根分区, disk, inode, HostRootDiskLow, 日志占满, No space left

## 1. 现象特征
1. 宿主机根分区使用率超过 `85%`，随时可能触发 `No space left on device` 导致应用写日志失败、数据库拒写甚至容器崩溃。

## 2. 标准排查步骤（L0 只读取证）
1. **核实磁盘水位**：查询 `(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100` 确认精确占比。
2. **检查关联容器日志与状态**：调用 `get_container_status` 确认业务容器是否已受磁盘影响异常退出。

## 3. 分级处置策略
- **高危红线（始终人工处理）**：宿主机磁盘清理存在误删业务数据与日志句柄未释放风险，**一律推荐 `manual_escalation`**，严禁 AI 自动删除宿主机或业务目录中的任何文件。

## 4. 人工安全排查与清理步骤
1. SSH 登录宿主机同时检查容量与 Inode：`df -h && df -i`。
2. 逐级定位大目录：`du -xh --max-depth=1 / 2>/dev/null | sort -hr | head -n 15`。
3. 排查已被删除但进程仍占句柄的“幽灵大文件”：`lsof +L1 | grep -i deleted`。
4. **安全清空正在写入的超大日志**：使用 `truncate -s 0 <日志路径>`（切勿直接 `rm -f` 正在被进程打开的文件）；清理无用 Docker 镜像缓存可用 `docker image prune -f` 与 `docker builder prune -f`。
5. 长期根治：配置 `/etc/docker/daemon.json` 容器日志轮转（`max-size: 20m, max-file: 3`）及 `logrotate` 定期切割压缩。

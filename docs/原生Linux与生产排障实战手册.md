# 原生 Linux 与云原生生产排障实战手册（SRE 内功篇）

> **为什么写这份手册？**
> AI 和 AIOps 平台可以帮你秒级拉证据、做降噪、提效率，但**真正的运维工程师必须具备“脱离 AI 也能独立救火”的硬实力**——当监控挂了、外网断了、AI 误判了，或者线上出现未知的底层内核/网络故障时，救命的永远是你手里的原生 Linux 与 Docker 命令。
>
> 本手册面向日常学习与真实企业值班场景，全程使用**标准原生 Linux / Docker / Systemd 命令**，覆盖日志排查与安全清理、6 大高频生产故障的纯手工一步步定位与修复方法。

---

## 一、生产应急排查铁律与「60 秒宿主机体检」

### 1. 企业级故障处置四步法（永远不要上来就乱重启）

1. **第一步：先看影响面 & 先止损（保命优先）**
   - 先确认是**单机/单容器异常**还是**全局不可用**；如果核心业务大面积 5xx/不可达，优先评估快速止损（如摘除故障节点流量、回滚刚发布的版本、扩容或重启无状态容器），**不要在业务全挂时花半小时慢悠悠深挖源码**。
   - **黄金原则**：止损前如果时间允许，**保留现场证据**（截一段 `docker logs`、`dmesg`、线程栈 `jstack` 或 `top` 快照），否则一重启现场就没了，复盘无从查起。
2. **第二步：先查最近变更（80% 故障源于变更）**
   - 上线新代码了吗？改了配置/环境变量/Nginx 规则吗？证书过期了吗？定时任务（`crontab`）刚跑了吗？上游数据库或云厂商有维护吗？
3. **第三步：用 USE + RED 方法论找瓶颈**
   - **基础设施看 USE**：Utilization（使用率）、Saturation（饱和度/排队）、Errors（硬件或内核错误）——依次检查 **CPU → 内存 → 磁盘空间/IO → 网络**。
   - **业务接口看 RED**：Rate（QPS 流量是否暴涨）、Errors（5xx/4xx 错误率）、Duration（P95/P99 响应耗时）。
4. **第四步：验证恢复 & 写复盘根治**
   - 确认指标回落、核心业务接口连续返回 200 后才算止损完成；事后必须补根治措施（加限额、加日志轮转、修慢 SQL、补监控告警）。

### 2. 登录故障服务器后的「60 秒快速体检清单」

连上服务器后，按顺序敲下面 8 条命令，1 分钟内摸清整台机器的底细：

```bash
# 1. 看运行时间、登录人数与 1/5/15 分钟系统负载（Load 持续高于 CPU 核数即存在排队）
uptime && nproc

# 2. 看内核级报错（OOM Killer 杀进程、磁盘只读、网卡丢包都会写在这里，极重要！）
dmesg -T | tail -n 25

# 3. 看 CPU、内存、Swap 换入换出与上下文切换整体趋势（每秒刷新，共 5 次）
vmstat 1 5

# 4. 看真实可用内存（重点看 available 而不是 free！）以及 Swap 是否吃紧
free -h

# 5. 双查磁盘空间与 Inode（磁盘没满但 Inode 100% 同样会报 No space left on device）
df -h && df -i

# 6. 看本机监听端口与对应进程（确认服务到底有没有起来、有没有端口冲突）
ss -tulnp

# 7. 看所有容器运行状态、重启次数与退出码
docker ps -a --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

# 8. 看每个容器实时 CPU、内存占比与限额（一次性快照，不刷屏）
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"
```

---

## 二、原生日志查看、检索与安全清理大全

日志是生产排障的第一手证据，也是最容易把服务器磁盘打满的元凶。

### 1. Systemd 系统与宿主服务日志（`journalctl`）

适用于 SSH、Docker Daemon、Nginx、MySQL、自建 Systemd 服务：

```bash
# 查看某个服务的最近 100 行日志（如 docker / nginx / ssh）
journalctl -u docker -n 100 --no-pager

# 实时跟踪某个服务的日志输出（相当于 tail -f）
journalctl -u docker -f

# 按时间范围 + 报错级别精准过滤（最常用！排查刚才 30 分钟内的所有 error 以上报错）
journalctl -u nginx --since "30 minutes ago" -p err --no-pager
journalctl --since "2026-12-18 14:00:00" --until "2026-12-18 15:00:00" -p warning

# 查看 systemd 日志当前占用了多少磁盘
journalctl --disk-usage

# 安全清理旧系统日志（保留最近 7 天，或限制总大小不超过 200MB）
journalctl --vacuum-time=7d
journalctl --vacuum-size=200M
```

### 2. 传统文本日志文件检索组合拳（`/var/log/` 与业务日志）

```bash
# 实时查看日志并高亮过滤错误行（-E 支持正则，-i 忽略大小写）
tail -n 200 -f /var/log/nginx/error.log | grep -iE --color=auto "error|crit|timeout|502|504"

# 查看报错行以及它前后各 5 行上下文（-C 5 看堆栈极其好用！）
grep -n -C 5 -iE "Exception|OutOfMemory|Traceback" /path/to/app.log | tail -n 80

# 快速统计 Nginx 访问日志中状态码分布（一眼看出 5xx/4xx 有多少）
awk '{print $9}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -n 10

# 统计访问量最高的 Top 10 IP（排查恶意爬虫或接口刷爆）
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -n 10

# 统计最耗时的 Top 10 请求或高频报错 URL
grep " 500 " /var/log/nginx/access.log | awk '{print $7}' | sort | uniq -c | sort -rn | head -n 10

# 大日志文件不要用 cat 或 vim 直接打开（会卡死内存），用 less 或 zgrep（直接查 .gz 压缩包）
less +G /path/to/huge.log                  # 打开后直接跳到文件末尾，按 ?keyword 向上搜索
zgrep -i "Timeout" /var/log/nginx/error.log.*.gz | tail -n 50
```

### 3. Docker 容器日志查看与定位

```bash
# 查看容器最近 200 行并带时间戳
docker logs --tail 200 -t opspilot-demo-service

# 查看最近 15 分钟内包含 ERROR/WARN/500 的日志
docker logs --since 15m opspilot-demo-service 2>&1 | grep -iE "error|warn|exception|500|timeout"

# 实时追踪容器标准输出
docker logs -f --tail 50 opspilot-backend

# 找出宿主机上体积最大的 Docker 容器 JSON 日志文件（按大小倒序）
du -sh /var/lib/docker/containers/*/*-json.log 2>/dev/null | sort -hr | head -n 10
```

### 4. 生产环境安全清理日志铁律（新手最容易踩的大坑！）

> **⚠️ 致命坑：千万不要直接 `rm -f` 删除正在被运行中进程写入的大日志文件！**
> Linux 删除文件只是移除了目录项，只要应用进程还持有该文件的打开句柄（FD），**磁盘空间根本不会释放**，你会发现文件 `ls` 看不见了，但 `df -h` 依然 100%！

**✅ 正确的安全清理姿势：**

```bash
# 1. 对于正在被进程打开的日志文件：使用 truncate -s 0 或 : > 清空内容（保留文件句柄，空间立刻秒释放！）
truncate -s 0 /var/lib/docker/containers/<容器ID>/<容器ID>-json.log
# 或等价写法：
: > /path/to/running_app.log

# 2. 对于已经归档不再写入的历史旧日志（如 7 天前的 .log / .gz）：先预览再删除
find /opt/opspilot/data/chaos_disk -type f \( -name "*.log" -o -name "*.tmp" \) -mtime +7 -ls
find /opt/opspilot/data/chaos_disk -type f \( -name "*.log" -o -name "*.tmp" \) -mtime +7 -delete

# 3. 如果不小心误用了 rm -f 导致空间没释放，用 lsof 揪出「已删除但仍占空间」的进程：
lsof +L1 | grep -i deleted
# 解决方式：优雅重载或重启对应 PID / 容器（如 nginx -s reopen 或 docker restart <容器>），空间立即释放。

# 4. 清理 Docker 长期积压的无用构建缓存、悬空镜像（安全，不影响正在运行的容器）
docker system df                           # 先看容器/镜像/卷/构建缓存各占多大
docker image prune -f                      # 仅清理悬空旧镜像（<none>）
docker builder prune -f --keep-storage=1G  # 清理构建缓存，最多保留 1GB
```

**✅ 永久治本（配置自动轮转，一劳永逸）：**
1. **Docker 容器全局日志轮转**（`/etc/docker/daemon.json`，本项目已默认推荐）：
   ```json
   {
     "log-driver": "json-file",
     "log-opts": { "max-size": "20m", "max-file": "3" }
   }
   ```
2. **宿主机应用文本日志轮转**（`/etc/logrotate.d/my-app`）：
   ```text
   /var/log/my-app/*.log {
       daily
       rotate 14
       compress
       delaycompress
       missingok
       notifempty
       copytruncate
   }
   ```
   > 注意 `copytruncate` 参数：它会在复制归档后原地截断原文件，无需重启应用即可释放空间。
3. **OpsPilot 自身历史记录原生清理**：
   ```bash
   # 保留最近 7 天已闭环历史（不删除活跃故障，自动执行 SQLite VACUUM 压缩数据库）
   curl -X POST "http://127.0.0.1:8000/api/v1/maintenance/prune?days=7"
   ```

---

## 三、生产 6 大真实故障场景：纯手工一步步排障 SOP

以下是企业运维面试与真实值班中最常遇到的 6 类线上故障，按「现象 → 排查步骤 → 根因判断 → 止损与根治」完整拆解。

---

### 场景 1：CPU 使用率飙升 / 系统负载（Load Average）居高不下

**第一步：判断是「真忙计算」还是「等磁盘 IO」**
```bash
top -bn1 | head -n 20
# 重点看 %Cpu(s) 这一行：
#   us 高（如 >70%）：用户态业务代码死循环、频繁 GC、正则表达式回溯、高并发计算
#   sy 高（如 >30%）：内核态开销大（频繁系统调用、锁竞争、进程上下文切换风暴）
#   wa 高（如 >20%）：CPU 并不忙，而是在等慢磁盘读写（结合 iostat -xz 1 3 确认磁盘 util%）
```

**第二步：定位到具体容器、具体进程（PID）与具体线程（TID）**
```bash
# 按 CPU 排序看前 10 个进程
ps -eo pid,ppid,user,%cpu,%mem,stat,cmd --sort=-%cpu | head -n 11

# 容器场景：看哪个容器吃满 CPU
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"

# 深入定位该进程内部最耗 CPU 的线程（记下高 CPU 的 TID）
top -H -p <PID>
```

**第三步：抓取代码级现场证据（按语言选）**
* **Java 应用**：把高 CPU 线程 `TID` 转成 16 进制（`printf "%x\n" <TID>`），然后 `jstack <PID> | grep -A 30 <hex_tid>`，立刻看到卡在业务哪一行代码（或者 `jstat -gcutil <PID> 1000 5` 看是不是 Full GC 打满 CPU）。
* **Python / Go / 通用进程**：查容器最近日志 `docker logs --tail 100 <容器>` 看是否正在跑重任务/死循环；用 `strace -c -p <PID>`（短采 3 秒按 Ctrl+C）看系统调用分布。

**第四步：止损与根治**
* **快速止损**：若确认是异常死循环/失控报表任务，重启无状态容器（`docker restart <容器>`）或摘流扩容；若是非核心离线脚本，用 `kill -15 <PID>` 优雅终止（慎用 `kill -9`）。
* **长期根治**：加容器 CPU 限额防“吵闹邻居”拖垮整机；给重计算接口加限流/异步队列；优化慢代码与 JVM 堆/GC 参数。

---

### 场景 2：内存持续飙升 / 容器触发 OOMKilled（退出码 137）

**第一步：先区分「真内存不足」与「Linux 缓存占用」**
```bash
free -h
# ⚠️ 新手常错：看到 free 只剩 100MB 就以为内存爆了！
# Linux 会主动把空闲内存拿去做 buff/cache 加速磁盘读取，随时可回收。
# 真正要看的是最右侧的「available」列，以及 Swap used 是否持续攀升！
```

**第二步：确认是否发生了 Linux OOM Killer 强杀**
```bash
# 查宿主机内核 OOM 记录（铁证！）
dmesg -T | grep -iE "killed process|out of memory|oom-killer" | tail -n 20

# 查指定容器是否被 OOMKilled、上次退出码与内存限额
docker inspect <容器名> --format 'Status={{.State.Status}} OOMKilled={{.State.OOMKilled}} ExitCode={{.State.ExitCode}} RestartCount={{.RestartCount}} MemLimit={{.HostConfig.Memory}}'
# 若 ExitCode=137 且 OOMKilled=true，100% 实锤内存超限被内核强杀！
```

**第三步：找出内存大户并区分「泄漏」还是「限额太小」**
```bash
# 宿主机按 RSS 物理内存倒序看前 10 进程
ps -eo pid,user,%mem,rss,vsz,cmd --sort=-%mem | head -n 11

# 在 Grafana / Prometheus 看该容器过去 1~24 小时内存曲线：
#   - 呈锯齿状但平缓上升直撞上限 -> 内存泄漏（缓存无 TTL、连接/对象未释放）
#   - 一启动或刚来一小波流量就撞上限 -> mem_limit 设太小或 JVM -Xmx 未按容器限额配置
```

**第四步：止损与根治**
* **快速止损**：重启已卡死或反复 OOM 的无状态容器；若是限额过小且宿主机有余量，调大 `mem_limit` 后 `docker compose up -d <服务>`。
* **长期根治**：Java 应用保留内存堆转储（`-XX:+HeapDumpOnOutOfMemoryError`）交研发用 MAT 分析泄漏点；Python/Go 限制内存缓存大小（LRU/TTL）；在 2C2G 小内存宿主机务必保留适量 Swap 防止瞬间尖峰雪崩。

---

### 场景 3：磁盘空间 100% 或 Inode 耗尽（`No space left on device`）

**第一步：同时查容量与 Inode**
```bash
df -h
df -i
# 如果 df -h 才 40%，但 df -i 是 100%，说明某个目录堆积了数百万个极小的碎片文件（如 session/邮件队列/临时文件）！
```

**第二步：逐级下钻定位罪魁祸首目录（`-x` 排除其他挂载点，防止扫 `/proc` 卡住）**
```bash
# 看根目录一级子目录体积排行
du -xh --max-depth=1 / 2>/dev/null | sort -hr | head -n 15

# 发现比如 /var 很大，继续下钻
du -xh --max-depth=1 /var 2>/dev/null | sort -hr | head -n 15

# 直接找大于 100MB 的单个大文件
find / -xdev -type f -size +100M -exec ls -lh {} + 2>/dev/null | sort -k5 -hr | head -n 20

# 如果是 Inode 满，找出文件数量最多的目录
find /var -xdev -printf '%h\n' 2>/dev/null | sort | uniq -c | sort -rn | head -n 10
```

**第三步：如果 `df` 满但 `du` 算出来很小——查幽灵已删文件**
```bash
lsof +L1 | grep -i deleted | sort -k7 -rn | head -n 20
```

**第四步：安全释放与根治**
* 正在写入的日志用 `truncate -s 0 <文件>`；确认废弃的归档文件/核心转储/构建缓存用 `rm` 或 `docker builder prune`；`deleted` 占用需重载/重启对应进程。
* **根治**：补齐 `logrotate` 与 Docker `json-file` 滚动上限；对宿主机 `/` 分区配置 `>80%` 提前预警，不要等到 99% 才报警。

---

### 场景 4：接口大面积 HTTP 5xx 或 P95/P99 延迟暴涨

**第一步：先按状态码分清「死在网关」还是「死在业务内部」**

| HTTP 状态码 | 真实含义 | 首要排查方向 |
| :--- | :--- | :--- |
| **500 Internal Server Error** | 后端应用代码抛异常 | 立刻查应用报错日志（空指针、SQL 报错、Redis/DB 连接池耗尽） |
| **502 Bad Gateway** | Nginx/网关连不上后端，或后端刚处理就断连 | 后端进程挂了 / OOM 重启中 / 上游端口错 / Socket 缓冲满 |
| **503 Service Unavailable** | 后端过载拒接或正在维护 | 触发限流熔断、线程池打满、K8s Readiness 探针全败 |
| **504 Gateway Timeout** | 网关等后端响应超时（如 >60s） | 数据库慢 SQL 锁表、下游第三方接口超时卡死、死锁 |

**第二步：用 `curl` 原生命令分段测耗时（一眼看出慢在哪一跳）**
```bash
curl -o /dev/null -s -w "DNS:%{time_namelookup}s | TCP:%{time_connect}s | TTFB(后端处理):%{time_starttransfer}s | Total:%{time_total}s | Code:%{http_code}\n" http://127.0.0.1:8001/api/orders
# 如果 TCP 仅 0.001s，但 TTFB 高达 3.5s -> 100% 是后端代码或数据库慢，不是网络问题！
```

**第三步：查应用日志 + TCP 连接状态 + 上游依赖**
```bash
# 1. 拉最近 5 分钟应用报错日志
docker logs --since 5m <业务容器> 2>&1 | grep -iE "error|timeout|pool|refused|deadlock|500" | tail -n 50

# 2. 查 TCP 连接各状态分布（CLOSE_WAIT 暴涨通常是代码未关闭连接导致句柄泄漏）
ss -ant | awk 'NR>1 {++s[$1]} END {for (k in s) print k, s[k]}'

# 3. 测业务到数据库/Redis 端口连通性
nc -zv -w 3 <DB_HOST> 3306
nc -zv -w 3 <REDIS_HOST> 6379
```

**第四步：止损与根治**
* **快速止损**：若为刚发布版本引发 500，**立刻回滚上一版本**；若为连接池假死，滚动重启无状态实例止损；若为某个慢查询拖死数据库，协同 DBA `SHOW PROCESSLIST;` 评估 Kill 异常慢 SQL。
* **长期根治**：给所有下游 HTTP/DB/Redis 调用加上明确**连接超时 + 读取超时 + 熔断降级**；给高频查询补齐数据库索引。

---

### 场景 5：服务/容器宕机或无限重启（CrashLoop / Exited）

**第一步：先看容器状态与退出码（Exit Code 速查表）**
```bash
docker ps -a --format "table {{.Names}}\t{{.Status}}\t{{.RunningFor}}"
docker inspect <容器名> --format 'ExitCode={{.State.ExitCode}} OOMKilled={{.State.OOMKilled}} Error={{.State.Error}} FinishedAt={{.State.FinishedAt}}'
```

| 退出码 | 含义 | 常见真实原因 |
| :--- | :--- | :--- |
| **`0`** | 进程正常优雅退出 | 人工误执行 `docker stop`、脚本跑完退出、入口命令没前台阻塞 |
| **`1`** | 应用内部错误退出 | 启动配置缺失、语法错误、依赖库缺失、端口已被占用 |
| **`137`** | 收到 `SIGKILL` (128+9) | **最常见为内存 OOMKilled**，或被宿主机 `kill -9` 强杀 |
| **`139`** | 收到 `SIGSEGV` (128+11) | C/C++ 扩展段错误、镜像架构不匹配（arm64/amd64） |
| **`143`** | 收到 `SIGTERM` (128+15) | 正常收到停机信号优雅关闭（如发布滚动升级、`docker stop`） |

**第二步：看挂掉前最后 100 行遗言日志**
```bash
# 即使容器已经 Exited，docker logs 依然能读到它死前的全部输出！
docker logs --tail 100 <容器名>
```

**第三步：查端口冲突、挂载权限与健康检查**
```bash
# 查目标端口是否被宿主机其他进程占用
ss -tulnp | grep :8001

# 查挂载卷权限、环境变量是否配置正确
docker inspect <容器名> --format '{{json .Mounts}}' | python3 -m json.tool
```

**第四步：止损与验证**
```bash
# 修复配置或确认仅偶发退出后拉起容器
docker restart <容器名>
# 必须做健康复检（不要重启完就不管！）
sleep 5 && docker ps --filter name=<容器名> && curl -fsSI http://127.0.0.1:8001/health
```

---

### 场景 6：网络不通 / DNS 解析失败 / 跨主机连不上

按 **OSI 分层自底向上** 排查，绝不盲猜：

```bash
# 1. 本机网卡与路由是否正常
ip a && ip r

# 2. 目标 IP 路由是否可达（注意云厂商安全组可能禁 ICMP ping，ping 不通不代表 TCP 不通）
ping -c 3 <目标IP>

# 3. 域名 DNS 解析是否正常（容器内可排查 /etc/resolv.conf）
getent hosts <域名>      # 或 dig +short <域名>

# 4. 目标端口 TCP 三次握手是否通（最靠谱！）
nc -zv -w 3 <目标IP或域名> <端口>
# 如果卡住直到 timeout -> 90% 是云安全组、宿主机防火墙（ufw/iptables/firewalld）或中间路由拦截！
# 如果瞬间报 Connection refused -> 网络已到对方机器，但对方该端口上没有服务在监听！

# 5. 检查本机防火墙与 Docker 网络连通性
iptables -L -n --line-numbers | head -n 40
docker network inspect opspilot_opspilot-net --format '{{range .Containers}}{{.Name}}={{.IPv4Address}} {{end}}'

# 6. 终极核武器：抓包看数据包到底发出去没有、对方回没回 SYN-ACK 或 RST
tcpdump -i any -nn port 8001 -c 20
```

---

## 四、如何用 OpsPilot 刻意练习，把运维内功练扎实？

不要把 AI 当“替你干活的黑盒”，而要把它当成**24 小时陪你对答案的资深 SRE 导师**：

1. **先关闭自动自愈**：在飞书群发 `关闭自愈`（或说「帮我关闭自愈功能」点确认按钮），让平台只报警取证，不动手修复。
2. **盲测故障演练**：随机跑一个演练脚本（如 `bash /opt/opspilot/scripts/chaos/03_http_5xx_storm.sh` 或 `04_disk_pressure.sh`）。
3. **先脱离 AI 自己查 5 分钟**：只看飞书告警标题，**先不看 AI 根因结论**，直接 SSH 登录服务器，按本手册的原生命令（`docker stats`、`docker logs`、`curl`、`df -h`、`ss`）自己一步步查出根因并写下你的修复命令。
4. **再对照 AI 证据链复盘**：点开飞书卡片或发 `详情 <事件ID>`，对比 AI 调用了哪些工具、查了哪条 PromQL、命中了哪篇 SOP，看看自己的排查路径漏了哪一步、慢在哪里。
5. **亲手执行原生命令验收**：在服务器敲下你自己的原生修复命令（如 `rm` / `truncate` / `docker restart`），观察 OpsPilot 后台的 `Auto-Verify Reconciler` 在 5~10 秒内自动核销闭环并回传 MTTR！

这样练上几轮，**Linux 命令、Docker 排障、Prometheus PromQL、企业 SOP 思维** 全部会变成你自己的肌肉记忆，面试时每一条都能讲得有理有据！

---

## 五、工作随手翻：高频原生命令口袋速查表

| 排查维度 | 高频核心命令 | 一句话用途 |
| :--- | :--- | :--- |
| **全局体检** | `uptime` / `dmesg -T \| tail` / `vmstat 1 5` | 查负载、内核 OOM/硬件报错、CPU/IO 趋势 |
| **CPU 排查** | `top -H -p <PID>` / `ps -eo pid,%cpu,cmd --sort=-%cpu \| head` | 找最耗 CPU 的进程与内部线程 |
| **内存排查** | `free -h` / `ps -eo pid,%mem,rss,cmd --sort=-%mem \| head` | 看真实 `available` 内存与内存占用 Top 进程 |
| **磁盘排查** | `df -h` / `df -i` / `du -xh --max-depth=1 / \| sort -hr` | 查容量、Inode 与逐级定位大目录 |
| **幽灵大文件** | `lsof +L1 \| grep -i deleted` | 找出已被 `rm` 但进程未释放句柄的隐形大文件 |
| **安全清日志** | `truncate -s 0 <文件>` / `journalctl --vacuum-size=200M` | 不断开进程句柄立刻释放日志空间 |
| **日志检索** | `grep -n -C 5 -iE "error\|timeout" <日志>` | 带前后 5 行上下文精准过滤错误堆栈 |
| **网络排障** | `ss -tulnp` / `nc -zv -w 3 <IP> <Port>` / `curl -v` / `tcpdump` | 查监听端口、TCP 连通性、HTTP 分段耗时与抓包 |
| **Docker 排障** | `docker ps -a` / `docker stats --no-stream` / `docker logs --since 10m` | 查容器状态、资源水位、退出码与近期日志 |
| **Docker 诊断** | `docker inspect <容器> --format '{{json .State}}'` | 核实 `OOMKilled`、`ExitCode`、`StartedAt` |
| **Prom 校验** | `promtool check rules /etc/prometheus/alert_rules.yml` | 改完告警规则先校验语法，再 `POST /-/reload` 热加载 |

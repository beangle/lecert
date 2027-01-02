# lecert 生产上线 TODO

基于当前实现及 lego v4.35.2 源码核对。P0 为无人值守上线前必须完成，P1 为已确认缺陷或兼容性限制，P2 为运维与发布完善。

## P0 上线前必须

- [ ] 安全原子写 PEM：`src/lecert/deploy.d` 当前先以默认权限写固定临时名 `.tmp`/`.restore`，再 `chmod 0600`，崩溃或 SIGKILL 可能留下 `0644` 私钥，并存在并发覆盖/目录可写时的 symlink 风险。改为唯一临时文件、`O_CREAT|O_EXCL` 直接 `0600` 创建、写入后 `fsync`、rename 后同步父目录；systemd 增加 `UMask=0077`。
- [ ] 串行执行锁：`apply`/`renew` 当前无互斥，手工执行可能与 timer 重叠，导致 lego 状态和 HAProxy 部署互相踩踏。对修改类命令加 `flock`，冲突时明确退出。
- [ ] 子进程超时：lego、`haproxy -c`、reload 命令均无超时，systemd oneshot 默认也无启动超时。为 lego 和校验/reload 增加可配置超时与超时错误。
- [ ] reload 一致性与异步确认：PEM 相同即跳过 reload，进程在 rename 与 reload 之间退出后不会自动补 reload；且 `systemctl reload haproxy` 返回成功不等于新 worker 已加载证书。记录最近一次成功 reload 的 PEM 摘要，不一致时补 reload，并在 reload 后确认 HAProxy 仍健康。
- [ ] `apply` 幂等化：当前 `apply` 调用 lego `run`，不检查已有证书，重复执行会重新签发并消耗 ACME 限额；`docs/usage.md` 又在部署后建议再次执行 `apply`，需改代码或文档。已有有效证书时应拒绝或转走 renew。
- [ ] lego/证书预检：校验 lego 主版本为 4.x；校验证书可解析、key/cert 配对、SAN 与配置一致、有效期充足；让 `status`/`doctor` 输出到期时间、SAN、key 配对、HAProxy 校验结果，并在异常时返回非零。
- [ ] 续期失败告警：timer 每天运行但 service 无 `OnFailure`，`status` 也不是健康探针。接入监控/告警，至少上报上次成功部署时间、证书剩余天数和最近失败状态。

## P1 缺陷与兼容性

- [ ] 修复 `lecert --version` / `lecert -v`：当前被 `getopt` 提前拒绝并以 2 退出，`src/lecert/main.d` 中的判断不可达。
- [ ] 修复空 `reload_command` 的结果：`reloadHaproxy` 直接返回，但 `deploy` 仍返回 `reloaded=true`，会错误打印“HAProxy reloaded”。
- [x] 收紧 `renew_days` 范围：默认 15，限制 3..30，避免接近有效期上限时每次运行都触发续期。
- [ ] 处理 SAN 变更：lego `renew` 默认会合并旧证书域名，把 `domain` 从 `*.example.com` 改回 `example.com` 不会自动移除 `*.example.com`；增加 `--force-cert-domains` 选项或明确要求重新签发。
- [ ] 配置安全校验：root 服务会执行配置中的 `reload_command`，加载配置时应校验文件为 root 所有且非 group/world 可写；固定 lego 绝对路径并确保 `lego_path` 为 0700。
- [ ] HAProxy 兼容性：当前强制 `0600`，若 HAProxy 以非 root 用户运行会读不到证书；同时 `haproxy -c -f` 只覆盖单配置文件。增加证书 owner/mode 配置及额外校验参数/多 `-f` 支持。
- [ ] 多证书与额外 SAN：当前仅支持一个 base domain 加可选 wildcard，systemd 也是单实例。按需增加多域名配置与 `lecert@.service` 模板。
- [ ] 调整 lego 非 TTY 随机等待：lego 4.35 续期时会额外随机休眠最多 8 分钟；timer 已有 `RandomizedDelaySec=1h`，可传 `--no-random-sleep` 让执行时长可控。

## P2 发布与运维

- [ ] 建立 CI：运行单测、本地验证、真实 HAProxy 配置检查及 `systemd-analyze verify`。
- [ ] 补测试：reload 失败回滚、无变化路径校验、并发锁、临时文件权限、证书过期/key 不匹配、SAN 变化、`--version`。
- [ ] 发布产物：当前二进制动态依赖 libphobos/libdruntime；确定静态构建或随包发布运行时，提供版本号、校验和与可追溯 tag，版本号不再硬编码。
- [ ] 固定供应链：lego 安装文档补充官方校验和/签名验证，并记录与 lecert 兼容的版本范围。
- [ ] 增加真实 ACME staging 端到端验证流程，至少覆盖首次签发、无变化续期、到期续期和 HAProxy reload。

## 已核实，无需重复排查

- `scripts/verify-local.sh` 当前可通过。
- lego v4.35.2 支持 `ALICLOUD_RAM_ROLE`，参数 `-d`、`run`、`renew --days` 与当前调用一致。
- lego 默认证书文件名 `<first-domain>.crt/.key` 与当前路径拼接一致。
- HAProxy 3.4.8 同时接受“私钥在前、证书在后”和“证书在前、私钥在后”的合并 PEM，当前顺序无需调整。

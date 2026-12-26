# LAN-only 模式（Tailscale 直连）

LAN-only 模式是本 fork 在 upstream 之上的新增能力：Host 与 Client **完全不依赖任何中心 Server**（不注册、不登录、不经过中继），Host 在局域网内监听一个 WebSocket 网关，Client 直连该地址，端到端加密仍然走完整的 `Noise_IK_25519_ChaChaPoly_SHA256` 协议。官方 Server 模式（多设备管理、扫码配对、公网中继）不受影响，两种模式互斥，由配置决定。

设计目标：把信任边界收缩到你自己的网络里（家庭局域网 / Tailscale tailnet），消除对托管协调服务的依赖与元数据暴露。

## 工作原理

- Host 插件启动时在受限地址（loopback / RFC1918 私网 / `100.64/10` CGNAT 即 Tailscale / ULA IPv6）上监听 `ws://<addr>:<port>/ws/v1/connect`，默认端口 **8790**。
- 这个监听器**扮演网关角色说出与官方 Server 相同的帧协议**（`hello` → `connect.request` → `secure.handshake` → `relay`），但纯内存本地实现：连接登记、信任决策、Noise 握手终结都在 Host 进程内完成。数据全部留在这一条控制 socket 上（Relay 模式），不分配中继端点、不签发恢复 ticket，因此也不存在断线重放恢复路径。
- 加密不变量与官方模式完全一致：Noise IK 握手带 `createNoisePrologue(connectionId, hostDeviceId, clientDeviceId)`，业务数据全部经 ChaCha20-Poly1305 加密，Host 用本地 `trustedPeer` 里的客户端公钥做身份认证（fail-closed）。
- 与官方模式的差异仅在于"信任根从 Server 成员关系换成手填公钥"：
  - **首次配对**：Client 配置里写好 Host 的 `hostPublicKey`（Host 启动日志会打印自己的公钥与指纹），握手时出示 `HMAC-SHA256("lan-pairing:"+PIN, deviceId‖publicKey)` 配对证明；Host 验通过后把该客户端公钥写入本地信任列表（`membershipId: 'lan-only'`）。PIN 只需在**首次**配对时配置，之后可以删掉。
  - 之后每次连接，Host 校验客户端公钥与本地记录一致（不一致即拒绝，防身份替换）。
- fail-closed：监听地址白名单以外的来源（公网 IP）直接断开；未知的 `hostDeviceId`、不匹配的 identity key、缺配对证明一律拒绝；帧解析逐条按 zod schema 校验；75 秒无心跳自动断开。

## 配置

### Host（被控端）

```yaml
# profile / 插件配置
lanOnly:
  enabled: true
  # 可选；缺省时自动从本机网卡挑一个私网/Tailscale 地址，绝不回退到 0.0.0.0
  listenAddress: 192.168.1.10
  port: 8790          # 可选，默认 8790
```

`lanOnly.enabled: true` 时**不要再配置 serverUrl**，两者互斥（配置校验会直接报错）。Host 启动日志会打印：

```
[ds-harness-remote] LAN-only listener ready at ws://192.168.1.10:8790/ws/v1/connect (deviceId=…, fingerprint=…)
```

把 `fingerprint`/公钥抄给 Client 端配置。

### Client（控制端）

```yaml
lanOnly:
  enabled: true
  hostAddress: 100.64.0.2        # Tailscale IP 或局域网 IP，可带端口/scheme
  hostDeviceId: <Host 启动日志中的 deviceId>
  hostPublicKey: <Host 启动日志中的 fingerprint 公钥>
  pairingPin: 可选-仅首次配对    # 6-64 字符
```

Client 的设备列表会显示这一个固定 Host（`lan-host`），选中即直连。

### Tailscale 用法

1. Host 和 Client 都加入同一个 tailnet。
2. Host 的 `lanOnly.listenAddress` 填 Tailscale 分配的 `100.64.x.x`（或不填，自动选择逻辑优先挑 `100.64/10` 地址）。
3. Client 的 `hostAddress` 填 Host 的 Tailscale 主机名或 `100.64.x.x`。
4. 如果开了 Tailscale ACL，放行 TCP 8790。

这样物理上只有 tailnet 成员能触达监听端口，叠加 Noise E2E + 手填公钥 pinning，攻击面只剩下"tailnet 内被入侵的机器"。

## 安全说明

- **监听地址白名单**是硬约束：bind 和每连接校验都走 `isLanOnlyAddress`（127/8、10/8、172.16/12、192.168/16、100.64/10、::1、fe80::/10、ULA）。解析不到私网地址时启动直接报错，不会静默绑到所有网卡。
- 传输层只有 `ws://`（无 TLS）——机密性完全由 Noise 提供，LAN/Tailscale 只需提供可达性与来源地址白名单。不要把端口对公网放行。
- Host 侧自动化审批（"本机模拟点击确认"）这个 upstream 已知风险在 LAN-only 下依然存在：能连上 Host 的已配对客户端发起的工具调用审批会走你本机的确认流程，请配合 DSH 的审批策略使用。
- 未做第三方安全审计；改动集中在新文件（`packages/plugin/src/lan-*.ts`），协议与加密代码全部复用 upstream 原实现。

## 文件地图

| 文件 | 作用 |
| --- | --- |
| `packages/plugin/src/lan-address.ts` | 监听地址白名单、拨号地址规范化、监听地址自动选择 |
| `packages/plugin/src/lan-listener.ts` | Host 侧 WS 网关 + 状态机 + LanPeerChannel（Noise responder） |
| `packages/plugin/src/lan-client.ts` | Client 侧拨号（AdaptiveTransport 复用）+ Host 公钥 pinning |
| `packages/plugin/src/lan-pairing.ts` | 首次配对 HMAC 证明 |
| `packages/plugin/src/config.ts` | `lanOnly` 配置 schema（entry/zod/resolve 四处同步） |
| `packages/plugin/src/service.ts` | Host 启动/停止接线 |
| `packages/plugin/src/client-connection.ts` | Client connect() 的 lanOnly 分支 |
| `packages/plugin/src/client-runtime.ts` | LAN-only 设备列表（单 Host 合成条目） |
| `packages/webrtc/src/adaptive-transport.ts` | 仅新增 `connectRequestExtras`（向后兼容的透传字段） |

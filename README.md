# prometheus-webhook-feishu

Alertmanager 到 Lark/飞书自定义机器人的单向通知适配器。只用 Go 标准库，编译为静态二进制，运行镜像基于 `scratch`。

```
Alertmanager --HTTP/HTTPS--> prometheus-webhook-feishu --HTTPS--> Lark/飞书自定义机器人
```

支持 `open.feishu.cn` 和 `open.larksuite.com`；出站始终使用 HTTPS 和系统 CA。

## 接口

### `POST /webhook`

- 只接受 `POST`，必须携带 `Content-Length`，body 上限 1 MiB。
- 必须携带 `Authorization: Bearer <token>`。
- 启用 mTLS 时必须有通过校验的客户端证书；启用 CRL 时还要求证书未吊销且签发者有对应 CRL。
- 并发上限 10。成功返回 `{"status":"ok"}`；Lark 失败返回 502 供 Alertmanager 重试。

### `GET /healthz`

liveness 探针。只校验 `FEISHU_WEBHOOK_URL` 的合法性，不访问网络，不反映 CRL 状态。

### `GET /readyz`

readiness 探针。未配置 CRL 时返回 200；任一 CRL 过期、不可读或解析/验签失败返回 503，body 为 `{"status":"not ready","reason":"client_cert_revocation_unavailable"}`。

`/healthz` 和 `/readyz` 不要求客户端证书；其他路径在启用 mTLS 时都要求。

## 环境变量

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `FEISHU_WEBHOOK_URL` | 是 | `https://open.feishu.cn/open-apis/bot/v2/hook/...` 或 `https://open.larksuite.com/open-apis/bot/v2/hook/...`，不允许端口和用户信息 |
| `WEBHOOK_TOKEN` | 是 | Bearer token；为空或 `<no value>` 时启动失败 |
| `PORT` | 否 | 默认 `5000`，监听 `0.0.0.0` |
| `TLS_CERT_FILE` | 否 | 服务端证书链 PEM，leaf 在前；与 `TLS_KEY_FILE` 同时设置后启用 HTTPS |
| `TLS_KEY_FILE` | 否 | 服务端私钥 PEM，支持 PKCS#8、PKCS#1、EC、ML-DSA |
| `TLS_MIN_VERSION` | 否 | `1.2` 或 `1.3`，默认 `1.3` |
| `TLS_REQUIRED` | 否 | `true` 时未配置服务端证书直接启动失败，默认 `false` |
| `TLS_CLIENT_CA_FILE` | 否 | 客户端 CA PEM，设置后启用 mTLS；只信任该文件中的 CA |
| `TLS_CLIENT_CRL_FILE` | 否 | CRL bundle：PEM 可含多个 `X509 CRL`（每个直接签发 CA 一个）或单个 DER；需要 `TLS_CLIENT_CA_FILE` |
| `TLS_SELFTEST_CLIENT_CERT_FILE` | 否 | `--self-test` 在 mTLS 下使用的客户端证书 |
| `TLS_SELFTEST_CLIENT_KEY_FILE` | 否 | 对应的客户端私钥 |

`TLS_CERT_FILE` 和 `TLS_KEY_FILE` 必须同时设置；只设置其中一个、或其他 TLS 变量缺少服务端证书时启动失败。证书、私钥和 CRL 按 mtime/大小热加载，客户端 CA 变更需重启。容器以 UID 65534 运行，挂载文件必须对该用户可读。

## mTLS 与 CRL

- 启用 mTLS 后，TLS 层使用 `VerifyClientCertIfGiven`；客户端证书只在非探针路径强制，缺失返回 401。Bearer token 仍然必须提供。
- 启用 CRL 后，每个直接签发客户端证书的 CA 必须有一份 CRL；缺失、过期或不可读时拒绝该 issuer 的客户端。
- bundle 结构或验签错误时全局拒绝；单个 issuer 的 CRL 过期只影响该 issuer。
- 每个 issuer 的 `CRL number` 必须递增；低号或同号异内容会被忽略并记录 warning。
- 支持 PEM 多 `X509 CRL` block 或单个 DER；不支持 delta/indirect CRL、`issuingDistributionPoint` 和未知 critical 扩展。
- TLS 端口收到明文 HTTP 返回 400。

## Kubernetes 探针

```yaml
livenessProbe:
  httpGet: {path: /healthz, port: 5000, scheme: HTTPS}
readinessProbe:
  httpGet: {path: /readyz, port: 5000, scheme: HTTPS}
```

## Alertmanager 配置示例

```yaml
receivers:
  - name: feishu
    webhook_configs:
      - url: https://feishu-notify.example.com/webhook
        send_resolved: true
        http_config:
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/feishu-token
          tls_config:
            ca_file: /etc/alertmanager/feishu-ca.pem
            cert_file: /etc/alertmanager/alertmanager-client.pem
            key_file: /etc/alertmanager/alertmanager-client-key.pem
            server_name: feishu-notify.example.com
            min_version: TLS13
```

不使用 mTLS 时删除 `cert_file`/`key_file`；服务端证书由公网 CA 签发时删除 `ca_file`；`server_name` 在 URL 主机名与证书 SAN 一致时可省略。

## 飞书机器人

安全设置使用自定义关键词 `Prometheus告警`；卡片标题和 note 包含完整关键词。不支持签名校验。

## 状态码

| 情况 | 状态码 |
| --- | --- |
| 成功 | 200 |
| JSON 非法、字段缺失 | 400 |
| 方法不对 | 405 |
| token 缺失/错误或缺少客户端证书 | 401 |
| 客户端证书无效、已吊销或签发者缺少 CRL | 403（已有连接）；新连接握手失败 |
| body 超过 1 MiB | 413 |
| 并发超过 10；CRL 过期或不可用（已有连接） | 503 |
| Lark 业务失败、网络错误、超时 | 502 |
| 其他 TLS 握手失败 | 连接失败，无 HTTP 响应 |

## 自检

```bash
kubectl -n prometheus exec deploy/feishu-notify -- /prometheus-webhook-feishu --self-test
```

发送一条真实 `LinkTest` 告警并走完整链路。成功退出码 0；失败退出码 1，原因看容器日志。启用 TLS 时使用 HTTPS 并 pin `TLS_CERT_FILE`；启用 mTLS 时需要 `TLS_SELFTEST_CLIENT_*`，除非服务端证书本身允许 clientAuth。

## 构建与运行

本地构建：

```bash
go build -o bin/prometheus-webhook-feishu .
```

容器构建与运行：

```bash
podman build -t prometheus-webhook-feishu .
podman run --rm -p 5000:5000 \
  -e FEISHU_WEBHOOK_URL='https://open.feishu.cn/open-apis/bot/v2/hook/xxx' \
  -e WEBHOOK_TOKEN='change-me' \
  prometheus-webhook-feishu
```

镜像发布到 `ghcr.io/little-sparkleeesss/prometheus-webhook-feishu`：tag push 发布 `release-<tag>`，手动 dispatch 发布 `main`。部署时使用 digest，不要长期使用浮动 tag。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。

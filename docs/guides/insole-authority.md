# 鞋垫使用证书、主管密码与鞋垫归属（RAY-1171）

智能鞋垫协议 V1.6 要求云端签三样东西：终端证书（§3）、带主管位的证书（§8 mode 1）和绑定机构的许可（§9，type 1）。本服务把它们加在现有的机构账号和终端登录上，不另建账号。方案见 Linear RAY-1171。

## 接口

全部用终端访问令牌（`/v1/access/terminal-activate`、`/terminal-refresh` 得到的）。机构号、终端号、鞋垫号是鞋垫上的 u64，这里写成 16 位小写十六进制；公钥、证书和签名用 base64。

| 接口 | 用途 |
| --- | --- |
| `POST /v1/insole-authority/credential` | 交出终端静态公钥（P-256，X‖Y 64 B），取证书；登录和每次续期都调用。已登记主管密钥且主管密码没换过时，同时返回主管证书 |
| `PUT /v1/insole-authority/supervisor-password` | 设置或更换机构的主管密码，要重新输入机构账号密码；两者不能相同，至少 12 个字符 |
| `POST /v1/insole-authority/supervisor-credential` | 输入主管密码，登记本终端的主管公钥，取主管证书。主管私钥留在终端上，用主管密码加密 |
| `POST /v1/insole-authority/bind-licences` | 取绑定许可。第一家来取的机构拥有这只鞋垫，别家回 `E-IAU-409-OWNED-ELSEWHERE` |
| `PUT /v1/insole-authority/insoles/{device}/identity` | 上报鞋垫的 iStat。第一次保存，以后不同就回 `E-IAU-409-IDENTITY-CHANGED` |
| `GET /v1/insole-authority/directory` | 本机构的终端号和名称、鞋垫和 iStat，供离线显示持有者、核对身份 |
| `POST /v1/insole-authority/takeovers` | 终端联网后上传接管记录，主管强制接管必须上传 |

平台运营（OWNER、OPERATIONS 角色）另有两个接口，都写审计记录：`POST /v1/platform/insole-authority/insoles/{device}/release`（解除归属，转给别的机构）和 `.../identity-reset`（维修换板后接受新的 iStat）。

## 授权版本

鞋垫没有时钟，停用靠证书里的 epoch 和 minEpoch：

- 终端被停用（机构或平台运营），或主管密码更换后，本机构的 epoch 加 1。停用在本机构下一次调用这些接口时生效。
- 其余在用终端都取到新 epoch 的证书后，minEpoch 提到新值；最迟 7 天。
- 被停用后重新激活的终端拿到新的终端号。
- 输错主管密码或账号密码，每个机构 15 分钟内最多 5 次，之后回 `E-IAU-429-LOCKED`。

## 签名密钥

与 OTA 签名密钥、`FEETFORCEPLATE_LICENSE_PRIVATE_KEY_B64` 都不同的 Ed25519 密钥。1 号日常使用，2 号离线备用；两把的公钥都要编进正式固件。

- `FEETFORCEPLATE_INSOLE_AUTHORITY_KEY_FILE`：一行 base64 的 32 B 种子，权限必须是 0600、属于服务用户。
- `FEETFORCEPLATE_INSOLE_AUTHORITY_KEY_ID`：1 或 2，默认 1。

不配置时这些接口回 `E-IAU-503-UNAVAILABLE`，其他功能不受影响。协议公开的测试密钥（keyId 0）和 License 密钥都会被拒绝。服务器现有的备份不包含密钥文件，要另做加密备份。

生成种子（在离线电脑或服务器上，由负责人运行，私钥不进仓库、不发到聊天里）：

```bash
umask 077 && python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())" > insole-authority-1.key
```

公钥（编进固件 `AUTH_PUB1=`、`AUTH_PUB2=`）可以用 `cryptography` 从种子算出。

## 数据库

迁移 `0024_insole_authority`：只新增表，行级安全按机构隔离，只有 activation 角色能读写；`device.insole_owner_directory` 只存鞋垫号和机构，主键保证一只鞋垫只属于一家机构。回退应用版本时这些表留着不用即可。

## 这一版不包含

远程交接单（3C mode 2）和后台批准的接管许可（type 2）、机构网页后台、小程序。

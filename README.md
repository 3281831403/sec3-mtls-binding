访问令牌绑定了客户端证书，可令牌被拷到另一台机器上照样能用，因为绑定只记了证书指纹的前几位：令牌必须绑定证书公钥的完整指纹；指纹算法必须受控；绑定必须与令牌生命周期一致；换证书必须使令牌失效；指纹比较必须恒时；批量校验各请求独立。不变量：任何证书与绑定不符的令牌都被拒绝；同一令牌换证书必然失败。

## 数据形状

证书是普通字典，public_key 存放公钥字节，subject 是主体名，not_before 与 not_after 给出有效期窗口。

令牌是普通字典，含 sub、jti、iat 与 exp；绑定信息放在 cnf 键下，记录完整指纹与算法名。

存储是普通字典，按主体名索引。每条记录含 fingerprint、epoch、tokens 与 revoked：fingerprint 是当前证书的完整指纹，epoch 是换证代数，tokens 是已签发令牌的映射，revoked 是已失效的令牌标识列表。

策略是普通字典，含 fingerprint_algorithm、algorithms、require_binding 与 revocation 四个键。algorithms 是允许的指纹算法列表；require_binding 表示是否强制要求令牌带证书绑定；revocation 表示失效机制。

## 返回值

fingerprint 返回小写十六进制字符串，长度等于完整摘要的长度。

bind_token 返回新的令牌字典，含 cnf，cnf 内有 fingerprint 与 algorithm 两个键，原令牌保持不变。

check_binding、check_algorithm 与 check_lifetime 返回布尔值。绑定缺失、指纹不符、算法不在允许集合或生命周期不一致时返回假。

revoke_on_change 返回字典，含 subject、changed、epoch、revoked 与 updated_at。changed 表示证书是否变化，revoked 是本次失效的令牌标识列表。

validate_policy 返回问题列表，空列表表示策略可用。

bind_batch 返回字典，含 results、ok_count 与 all_ok。results 按请求顺序排列，每条含 subject、token_id、ok 与 reason。

## 契约

- 指纹取自证书公钥的完整摘要，不接受请求自行声明的算法。
- 绑定写入令牌，原令牌不被修改。
- 校验绑定比较完整指纹，缺失绑定视为失败。
- 令牌有效期不得超出证书有效期，绑定在令牌有效期内成立。
- 换证书后旧令牌全部失效，并返回被失效的令牌标识。
- 批量校验逐条独立处理，任何一条的结果不得影响另一条。
- 策略必须要求绑定，指纹算法必须限定在允许集合内，且必须声明失效机制。

## 运行

在仓库根目录运行 python -m pytest tests -q。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |


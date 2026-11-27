备份文件的加密密钥和数据放在同一个存储桶里，拿到存储访问权就同时拿到了钥匙和锁：备份密钥必须与备份数据分离存放；密钥必须按备份代次轮换；恢复必须校验备份完整性；不得在备份中留存明文密钥；密钥销毁必须使对应备份不可恢复；批量处理各备份独立。不变量：任何备份都无法在只有数据访问权的情况下解密；密钥销毁后对应备份不可恢复。

数据约定

备份清单是字典，字段包括 generation、digest、key_ref、key_store、data_store，以及可选的 previous_generation。generation 是大于等于 1 的整数，digest 是备份明文的 sha256 摘要，可以带 sha256: 前缀。key_ref 是密钥引用的非空字符串。key_store 与 data_store 是存储位置字符串，形式为 s3://桶名/前缀。previous_generation 是上一代次，缺省为 0。

策略是字典，字段包括 require_separation 和 master_key。require_separation 表示是否要求密钥与数据分开存放，缺省为真。master_key 是批量处理使用的主密钥字节串。

密钥库是字典，字段包括 generations 和 backups。generations 把代次映射到记录，记录包含 key 与 destroyed。backups 把代次映射到该代次的备份列表。销毁密钥后，对应代次的 key 置空，记录保留。

加密结果是字典，字段包括 alg、nonce、ciphertext 和 tag。alg 是算法标识，nonce 是随机字节串，ciphertext 与明文等长，tag 是完整性标签。加密结果不得包含密钥或密钥的明文副本。

批量输入是字典序列，每项包含 id、manifest 和 data。批量结果是 id 到结果的映射，成功项包含 ok、generation、backup 和 key_fingerprint，失败项包含 ok 与 error。key_fingerprint 是所用派生密钥的 sha256 十六进制摘要。

公开接口

parse_manifest 解析并规范化备份清单，非法清单抛出 ValueError。

check_separation 判断备份密钥与备份数据是否分离存放，返回布尔值。

derive_key 按主密钥和代次派生 32 字节备份密钥。

encrypt_backup 加密备份数据并附带完整性标签，返回加密结果字典。

check_integrity 用给定密钥校验备份完整性，返回布尔值。

destroy_key 销毁指定代次的密钥，返回销毁结果字典。

validate_manifest 返回备份清单的问题列表，合法清单返回空列表。

backup_batch 批量处理备份，返回每个备份的处理结果。

运行

在仓库根目录执行 python -m pytest tests -q。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |


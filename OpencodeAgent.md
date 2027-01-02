# Run hisotory of OpencodeAgent

## 20261226
```bash
opencode run 重新扫描工程，更新 README.md README-zh.md README-jp.MD
```
## 20261228
```bash
opencode run 把Nginx_Inner改成Nginx_Broker,并且更新相关文档，代码。
```
```bash
opencode run 扫描顶级README.md，看看Known limitations这里的情况有没有更新，我修改了不少代码。
```
```bash
opencode run 删除test文件夹，以及相关文档的描述。
```

```bash
opencode run 根据Propose.MD的描述，创建日语，中文文档。
```
```bash
opencode run Propose.MD强调各个空间的独立性，消息会根据空间进行路由，有空间的ACL，这个ACL是基于空间的，ACL会被保存再空间的证书文件里的自定义字段。Architecture 用UML图表示，Propose.MD强调了空间的独立性，消息会根据空间进行路由，有空间的ACL，这个ACL是基于空间的，ACL会被保存再空间的证书文件里的自定义字段。Architecture 用UML图表示。
```
```bash
opencode run Propose.MD Static Architecture (UML Class Diagram)过于复杂布局也不好。要更简洁的
```

```bash
opencode run Propose.MD Static Architecture UML Class Diagram 还是不好，不要类图表达 要更简洁的flowchart
```

```bash
opencode run Propose.MD Space 证书签发UML 时序图 改成更简洁的用例图
```
```bash
opencode run Propose.MD Space 证书签发UML 时序图 改成更简洁的用例图
```
```bash
opencode run 以Propose.MD内容，更新Propose-ja.md Propose-zh.md
```
```bash
opencode run  Propose-zh.md 没有更新，在做一次刚才的更新
```
```bash
opencode run  根据Propose-zh.md的新内容，修改 Propose-ja.md和 Propose.md
```

```bash
opencode run  修改包名拼写错误otmc-dashboard-space-servicee
```

```bash
opencode run  修改这个问题 dynamic-backend 只增不删，下线节点会一直是路由候选；nodeId 已存在时地址变更不写入
```

```bash
opencode run  修改DHT动态路由的逻辑，不要值比较64位的nodeId，而是比较nodeId的hash值整体
```

```bash
opencode run  Propose.MD这个名字和里面的内容匹配吗？有更好的名字吗？
```

```bash
opencode run  Propose.MD改成Whitepaper.md，也包括中文，日语
```

```bash
opencode run  Whitepaper-zh.md的新内容，修改 Whitepaper-ja.md和 Whitepaper.md
```

```bash
opencode run  Whitepaper-zh.md里面有大量的篇幅描述发布 ACL，想追加订阅的权限，默认{top}# 为基础权限，用户可以自我定制，但是需要在空间的证书里写入自定义字段，ACL会被保存再空间的证书文件里的自定义字段。
```


```bash
opencode run  根据Whitepaper-zh.md和当前的代码实现，生成plan.md，plan-ja.md，plan-zh.md 生成将来的计划文档，分成4个阶段，阶段1，阶段2，阶段3，阶段4 每个阶段大约1个月，优先级更低的都划归到阶段4，阶段1的优先级最高，阶段4的优先级最低。
```

## 20261229
```bash
opencode run  签发端写入了扩展，但 Broker 未读取/执行，按证书扩展强制校验 SUBSCRIBE/PUBLISH，默认订阅 {T}/#，修改这个问题。
```

```bash
opencode run  如果Space顶级证书里面没有写入自定义字段，使用默认的ACL规则。默认规则是" 
{
  "version": 1,
  "type": "ceiling",
  "namespace": "{T}",
  "pub": ["{T}/{I}/{L}/#"],
  "sub": ["{T}/#"]
}
"
```

```bash
opencode run  如果Space顶级证书里面有写入自定义字段，无法读取的时候也使用Broker默认的ACL规则。
```

```bash
opencode run  给Nodejs_Broker/test加上Github Actions CI。
```

```bash
opencode run 当前实现 仅取最深 3 个哈希，未显式确认 Top/Intermediate/Leaf 对应关系与 Space 边界 要求 严格校验 T→I→L 绑定和 Space 命名空间边界
```

```bash
opencode run ClientTopic 精确订阅存在时通配订阅丢失；重叠订阅重复投递；模块级全局 Map；解析器未设置 protocolVersion: 5 修改这个问题。
```

```bash
opencode run GitHub Actions 没有跑过 https://github.com/WatorVapor/otmc.broker/actions/runs/52532508275/job/162529324439
```
```bash
opencode run WebSocket_Gate下面的docker-compose.yml内容，转移到上层的docker-compose.yml里面
```

```bash
opencode run 检查一下 plan-zh.md 里面P0 有没有修改完毕
```

```bash
opencode run 挑战 nonce 不是一次性消费 修改这个问题。
```
```bash
opencode run 挑战时间窗文档未统一 修改这个问题,统一成5 分钟。
```
```bash
opencode run QoS 1/2、retain、will 未做清晰拒绝/降级，修改这个问题。QoS 1/2 降级成 QoS 0，retain/will 降级成不支持。
```


```bash
opencode run GitHub Actions 没有跑过 https://github.com/WatorVapor/otmc.broker/actions/runs/52644138561/job/162912992596
```

```bash
opencode run "
xiugai yixia de wenti 
- 挑战 nonce 一次性消费（之前被回退）
- 时间窗在代码与所有文档/计划中统一（之前也被回退）
- 真实临时 CA/证书链的端到端测试
- 明确“无效 ACL 扩展是拒绝还是回退默认”的规范冲突并统一代码/计划
"
```

```bash
opencode run "
jixu xiugai xiamian wenti 
- Nodejs_Broker/test/README.md 末尾 “Known behaviour locked in by the tests” 仍然写着旧的 wildcard 缺陷描述，已经过时，建议同步更新。
- P0 验收标准提到“阶段 2 所需的数据结构（如委托策略字段）已预留接口”，但当前代码中还没有明显的委托策略字段占位；如果严格按验收标准执行，可以补一个 schema 或字段注释。
- P0 工作项写了“定时器收尾”，但 redis_config.mjs  里的 endpoint 刷新定时器尚未追踪或清理；不过计划中阶段 3 的“修复进程退出：清理 endpoint 刷新定时器”已明确把它列为阶段 3 工作，因此可以视为已划到后续阶段。
"
```

```bash
opencode run "
 update plan*.md mark P0 fixed day as today.
"
```

## 20270102
```bash
opencode run "
无委托令牌、无 AUTH 0x19 Re-authenticate 权限刷新 修改这个问题。 问题修改方案 委托令牌校验、临时 ACL 与过期回收、重新认证流程
"
```

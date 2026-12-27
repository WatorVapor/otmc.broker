# Run hisotory of OpencodeAgent

## 20261226
```bash
opencode run Dashboard/www/index.html "broker.emqx.io 是公共测试 Broker，所有消息公开可见，请勿发送敏感数据。" 这段说明是不需要的 删除掉
```

```bash
opencode run Dashboard/www/setup/browser/leader/ 加入新功能 MQTT里面ACL规则写入，只在"空间1级证书Space 1st-Level CA"里面，参考Dashboard/www/setup/edge/leader/的实现，但是不是用openssl，现在Dashboard/www/setup/browser/leader/浏览器的证书生成保持不变
```


```bash
opencode run Dashboard/SpaceService 加入防止恶意注册功能，每次请求的时候客户端需要加上一个经过反复计算才能得到的随机数，服务端验证这个随机数是否正确，防止恶意注册 就像比特币的工作量证明一样，客户端需要计算一个随机数，服务端验证这个随机数是否正确，防止恶意注册
```

```bash
opencode run Dashboard/SpaceService 创建一个openapi的文档，记述/sign/client/space-1st-level和 /pow/challenge 的rest API接口，方便其他语言的客户端调用
```


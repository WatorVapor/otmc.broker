# Run hisotory of OpencodeAgent

## 20261226
```bash
opencode run Dashboard/www/index.html "broker.emqx.io 是公共测试 Broker，所有消息公开可见，请勿发送敏感数据。" 这段说明是不需要的 删除掉
```

```bash
opencode run Dashboard/www/setup/browser/leader/ 加入新功能 MQTT里面ACL规则写入，只在"空间1级证书Space 1st-Level CA"里面，参考Dashboard/www/setup/edge/leader/的实现，但是不是用openssl，现在Dashboard/www/setup/browser/leader/浏览器的证书生成保持不变
```

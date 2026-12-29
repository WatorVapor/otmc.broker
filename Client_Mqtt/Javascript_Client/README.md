# OTMC JavaScript MQTT Client

基于 [mqtt.js](https://github.com/mqttjs/MQTT.js) 的 OTMC MQTT 5 客户端库，同时支持 **Node.js** 和 **浏览器**，使用 **ES Module**，并自动完成 OTMC 的 `certchain` 增强认证（签名挑战）。

## 功能

- 使用 `mqtt.js` 连接 MQTT 5 Broker
- Node.js：通过 `mqtts://` + mTLS 客户端证书连接
- 浏览器：通过 Web Crypto API 使用 `CryptoKey` 签名（`wss://`）
- 自动处理 OTMC AUTH 挑战：
  - CONNECT 携带 `authenticationMethod=certchain`、`authenticationData=<证书链 PEM>`
  - 收到 AUTH 挑战后签名 `JSON.stringify({ challenge, timeStamp })`
  - 返回 `{ type: "client_auth", challenges: [{ data, signature, algorithm: "SHA256", keyAddress }], cert }`
  - 签名格式为 DER ECDSA（兼容 Broker 的 Node.js `crypto` 校验）
  - `keyAddress = base58(SHA-256(SPKI DER))`
- 浏览器额外提供 `WebSocket_Gate` 所需子协议生成（`auth.<token>` / `cert-<label>.<der>`）
- 附带 `parseSpaceInfo()` 解析 CONNACK 中 `userProperties.acl`

## 安装

```bash
npm install
```

## Node.js 用法

```js
import { connectOTMC, parseSpaceInfo } from 'otmc-mqtt-client';

const client = connectOTMC({
  url: 'mqtts://mqtt-edge.wator.xyz:8883',
  // 以下均可传入文件路径、PEM 字符串或 Buffer
  cert: './client_cert/client.space.chain.ca.crt', // 客户端证书链（leaf 在前）
  key: './client_cert/client-space-leaf.key',      // 客户端私钥
  ca: './server_cert/server-root.crt',             // 服务端 CA
  // 其它 mqtt.js 选项可直接传入
  // clientId: 'my-client',
});

client.on('connect', (connack) => {
  const { topSpace, midSpace, leafSpace } = parseSpaceInfo(connack);
  console.log({ topSpace, midSpace, leafSpace });

  const topic = `${leafSpace}/secure/topic`;
  client.subscribe(`${midSpace}/+/secure/topic`);
  client.publish(topic, 'Hello OTMC');
});

client.on('message', (topic, payload) => {
  console.log(topic, payload.toString());
});

client.on('error', (err) => console.error(err));
```

也可以使用 `createNodeAuth({ cert, key })` 只创建签名器，再自行配合 `mqtt.connect` 使用。

## 浏览器用法

浏览器没有文件系统概念，需要传入 Web Crypto `CryptoKey` 和证书链 PEM 字符串：

```js
import {
  connectOTMC,
  importPrivateKeyPem,
  parseSpaceInfo,
} from 'otmc-mqtt-client';

const privateKey = await importPrivateKeyPem(privateKeyPem, 'P-384');

const client = connectOTMC({
  url: 'wss://mqtt-browser.wator.xyz/mqtt',
  privateKey,
  certChainPem, // leaf -> intermediate -> top PEM 字符串
  clientId: 'browser_client_1',
});

client.on('connect', (connack) => {
  const { topSpace, midSpace, leafSpace } = parseSpaceInfo(connack);
  console.log({ topSpace, midSpace, leafSpace });
});

client.on('error', (err) => console.error(err));
```

若私钥是 PEM 且想一次性完成导入和 keyAddress 预计算：

```js
import { prepareBrowserCredentials, connectOTMC } from 'otmc-mqtt-client';

const creds = await prepareBrowserCredentials({
  privateKeyPem,
  certChainPem,
  namedCurve: 'P-384',
});

const client = connectOTMC({
  url: 'wss://mqtt-browser.wator.xyz/mqtt',
  ...creds,
  clientId: 'browser_client_1',
});
```

### 通过 OTMC WebSocket_Gate 连接

本仓库的 `WebSocket_Gate` 除了 MQTT 协议外，还会在 WebSocket 子协议里校验签名令牌（`auth.<base64url>` 与 `cert-*.<base64url>`）。可以使用：

```js
import {
  connectOTMC,
  buildWebSocketAuthProtocols,
} from 'otmc-mqtt-client';

const clientId = 'browser_client_1';
const protocols = await buildWebSocketAuthProtocols({
  privateKey,
  certChainPem,
  clientId,
});

const client = connectOTMC({
  url: 'wss://mqtt-browser.wator.xyz/mqtt',
  privateKey,
  certChainPem,
  clientId,
  reconnectPeriod: 0, // Gate 会拒绝重放旧令牌；重连前需重新生成 protocols
  createWebsocket: (url) => new WebSocket(url, protocols),
});
```

> `WebSocket_Gate` 会拒绝重放令牌，因此每次重连都需要重新调用
> `buildWebSocketAuthProtocols()` 生成新的时间戳和签名。

## 导出说明

| 导出 | 环境 | 说明 |
| --- | --- | --- |
| `connectOTMC(urlOrOptions, maybeOptions)` | Node / 浏览器 | 创建 mqtt.js 客户端并挂载 `handleAuth` |
| `createNodeAuth({ cert, key, ca })` | Node | 创建 Node 挑战签名器 |
| `createBrowserAuth({ privateKey, certChainPem })` | 浏览器 | 创建浏览器挑战签名器 |
| `importPrivateKeyPem(pem, namedCurve?)` | 浏览器 | 将 PKCS#8 PEM 私钥导入为 `CryptoKey` |
| `prepareBrowserCredentials(...)` | 浏览器 | 导入私钥并计算 `keyAddress` |
| `buildWebSocketAuthProtocols(...)` | 浏览器 | 生成 WebSocket_Gate 子协议 |
| `parseSpaceInfo(connackOrAcl)` | 通用 | 解析 ACL 得到 top/mid/leaf space |
| `buildChallengeMessage` / `buildAuthResponse` | 通用 | 底层挑战报文构造工具 |

浏览器和 Node.js 使用同一个 ES Module 入口 `index.js`，包入口会根据运行环境在运行时自动选择实现：

```json
{
  "main": "./index.js",
  "module": "./index.js",
  "exports": {
    ".": "./index.js",
    "./node": "./src/node.js",
    "./browser": "./src/browser.js",
    "./core": "./src/core.js"
  }
}
```

在 Node 里 `import ... from 'otmc-mqtt-client'` 和浏览器打包器里使用同一份 `index.js`。也可以显式从 `otmc-mqtt-client/node` 或 `otmc-mqtt-client/browser` 导入对应实现。

## 测试

```bash
npm test
```

测试使用 `node:test` 和 `test/fixtures/` 中的自签名 P-384 测试证书，不需要连接真实 Broker。

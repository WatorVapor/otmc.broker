# otmc.broker

OTMC MQTT 5 ブローカーのデプロイ: HAProxy と内部 TLS nginx の背後にある Node.js ブローカーで、サービスディスカバリとクロスブローカー pub/sub 用に 3 ノードの Valkey クラスタを使用します。別のダッシュボードスタックがクライアント証明書を発行してブラウザ UI を提供し、`WebSocket_Gate` がブラウザの MQTT-over-WebSocket クライアントをブローカーバックエンドへブリッジします。

## アーキテクチャ

### データパス

```mermaid
flowchart TD
    C[クライアント TCP<br/>mTLS 証明書チェーン] -->|MQTT 5 TCP :8883| H[HAProxy ゲート]

    H -->|Lua DHT ルーティング<br/>証明書ハッシュ距離| NA[Nginx Broker :18883<br/>TLS + mTLS]
    H -->|Lua DHT ルーティング<br/>証明書ハッシュ距離| NB[Nginx Broker :18883<br/>TLS + mTLS]

    C2[ブラウザ WebSocket<br/>auth token + 証明書プロトコル] -->|WSS :11443| WG[WebSocket Gate nginx]
    WG -->|UDS websocket.mqtt.sock| WSB[WebSocketToBroker]
    WSB -->|Node.js DHT ルーティング<br/>証明書ハッシュ距離| NA
    WSB -->|Node.js DHT ルーティング<br/>証明書ハッシュ距離| NB

    NA -->|UDS /var/run/otmc/mqtt.sock| BA[Node.js ブローカー A]
    NB -->|UDS /var/run/otmc/mqtt.sock| BB[Node.js ブローカー B]

    BA -.->|QoS 0 ローカル配信| SA[ローカル購読者]
    BB -.->|QoS 0 ローカル配信| SB[ローカル購読者]

    BA <-->|エンドポイント広告 + pub/sub| V[(Valkey クラスタ<br/>3 ノード、TLS 1.3)]
    BB <-->|エンドポイント広告 + pub/sub| V
    V -->|エンドポイント| D[dynamic-backend]
    D -->|cfg 書き込み + HUP| H

    DB[ブラウザ UI<br/>Dashboard/www] -->|HTTPS/HTTP3 :10443| DN[Dashboard nginx]
    DN -->|/api/v1/space/*| SS[SpaceService<br/>space.api.sock]
```

コアサービスは `network_mode: host` を使用するため、上記のポートはホストポートであり、公開されたコンテナポートではありません。

### コンポーネント

| パス | 役割 | 状態 |
| --- | --- | --- |
| `Nodejs_Broker/` | 実際の MQTT 5 サーバー。`mqtt-packet` パケットを直接解析し、certchain AUTH、ACL、UNSUBSCRIBE、クロスブローカー pub/sub を処理 | 有効 |
| `HAProxy_Gate/` | `:8883` の公開 mTLS イングレス、証明書ハッシュルーティング、バックエンドリロード | 有効 |
| `Nginx_Broker/` | ブローカー UDS への内部 TLS エンドポイント `:18883` | 有効 |
| `ValKey-Cluster/` | ディスカバリと pub/sub 用のホスト別 3 ノード Valkey デプロイ | 有効 |
| `Dashboard/` | `:10443` の静的ブラウザ UI と OpenSSL 署名 API | 有効 |
| `WebSocket_Gate/` | token/証明書検証と証明書ハッシュによるバックエンド選択を備えた WebSocket-to-MQTT ブリッジ | 有効 |
| `CXX_Broker/` | C++26/`async_mqtt` プロトタイプ | プロトタイプ、compose 未組み込み |
| `OutTest/client_mtls/` | エンドツーエンドの参照/テスト MQTT クライアント | リファレンス |

## リポジトリ構成

```text
Nodejs_Broker/                 MQTT 5 ブローカープロセス、UDS リスナー、pub/sub ブリッジ
HAProxy_Gate/                  HAProxy 設定、Lua ルーティング、動的バックエンド同期
Nginx_Broker/                   ブローカー UDS への TLS ストリームプロキシ
ValKey-Cluster/                ホスト別 Valkey TLS クラスタデプロイ
Dashboard/                     nginx + 静的 www + SpaceService
WebSocket_Gate/                WebSocket ブリッジ + nginx ゲート
OutTest/client_mtls/           mTLS MQTT 参照/テストクライアント
CXX_Broker/                    C++26 プロトタイプ
docker-compose.yml             コアイングレススタック
AGENTS.md                      コーディングエージェント向け運用ノート
```

ルートに `package.json` やワークスペースはありません。各サービスは独立したパッケージで、無視対象の `package-lock.json` を持ちます。

## クイックスタート

### 前提条件

- Docker と Compose。
- ホスト上の `/opt/otmc-deploy/otmc.secret/broker/` に証明書があること。これらはコンテナ内の `/usr/local/etc/certs/` にマウントされます。
- 到達可能な Valkey クラスタノード。`Nodejs_Broker/index.mjs` はリッスン開始前に Valkey へ接続し、クロスブローカー pub/sub チャネルを購読します。クラスタがないとブローカーは終了します。
- ブローカーホスト上にグローバル IPv6 アドレスを持つ `tailscale0` インターフェースがあること。`Nodejs_Broker/config.mjs` はそこから `config.mqtt.host` を導出します。インターフェースがない場合、広告されるホストは `undefined` になります。
- Node.js は通常ホストにインストールされていません。必要なマウント付きで `node:26` コンテナを起動する `run.x.bash` ヘルパーを使用してください。

### 1. コアイングレスを起動

```bash
docker compose up -d --build --no-deps haproxy mqtt-broker-terminator
```

`--no-deps` を使用してください。`haproxy` は `depends_on: mqtt-broker-nodejs` を宣言していますが、コミットされている `mqtt-broker-nodejs` サービスは `npm install` を実行せずに `node ./index.mjs` を実行するため、クリーンなチェックアウトでは `node_modules` がなくて終了します。素の `docker compose up -d` は実行しないでください。壊れている `mqtt-broker-nodejs`、`haproxy-syncbackend`、および古い `valkey` サービスも起動してしまいます。

### 2. ブローカーを起動

```bash
cd Nodejs_Broker
./run.x.bash       # 対話型 node:26 シェル
npm install        # 初回のみ
node index.mjs
```

このヘルパーは 4 つの証明書ディレクトリと `/dev/shm/otmc` をマウントします。`index.mjs` は `/var/run/otmc/mqtt.sock`（ホスト: `/dev/shm/otmc/mqtt.sock`）でリッスンし、エンドポイントを Valkey に広告して、クロスブローカー pub/sub チャネルを購読します。

### 3. 動的バックエンドディスカバリを起動

クリーンなチェックアウトには `HAProxy_Gate/backends/empty.cfg` しかありません。ブローカーが Valkey に自身を広告し、`dynamic-backend` が cfg ファイルを書き込むまで、HAProxy には `mqtt_backend_*` ターゲットがありません。

```bash
cd HAProxy_Gate/dynamic-backend
./run.x.bash       # 対話型 node:26 シェル
npm install        # 初回のみ
node index.mjs
```

このヘルパーは `/var/run/docker.sock` と `/usr/bin/docker` をマウントします。新しいバックエンドファイルを書き込んだ後、プロセスが `docker kill -s HUP otmc-haproxy` を実行して HAProxy をリロードするために必要です。compose の `haproxy-syncbackend` サービスには Docker ソケットも CLI もないため、HAProxy をリロードできません。

### 4. ダッシュボードスタックを起動

```bash
docker compose -f Dashboard/docker-compose.yml up -d
```

この compose スタックは `dash-nginx` と `dash-space`（SpaceService）を定義します。nginx は `Dashboard/www` を HTTPS と HTTP/3 で `:10443` 上に提供し、`/api/v1/space/*` を `space.api.sock` へプロキシします。`dash-space` は `client_cert` を読み書き可能でマウントし（`openssl` が CA シリアルファイルを更新できるようにするため）、初回起動時に `node_modules/express` がなければ `npm install --omit=dev` を実行してから `node ./server.mjs` を起動します。対話型開発には引き続きヘルパーを使用できます:

```bash
cd Dashboard/SpaceService
./run.x.bash       # 対話型 node:26 シェル
npm install        # 初回のみ
npm run dev
```

このヘルパーは `/dev/shm/otmc-dashboard` を `/var/run/otmc` にマウントします。

### 5. WebSocket_Gate を起動（任意）

```bash
docker compose -f WebSocket_Gate/docker-compose.yml up -d
```

これにより `websocket-to-broker` と `websocket-nginx-gate` が起動します。nginx ゲートは `:11443`（TLS、HTTP/2）でリッスンし、WebSocket アップグレードを `/var/run/otmc/websocket.mqtt.sock` へプロキシします。`websocket-to-broker` は起動時に `HAProxy_Gate/backends` を読み取り専用で読むため、`dynamic-backend` が新しいバックエンドを追加した後は再起動してください。対話型シェル:

```bash
cd WebSocket_Gate/WebSocketToBroker
./run.x.bash
npm install
node server.mjs
```

### 検証コマンド

すべての compose ファイルは解析できます:

```bash
docker compose config -q
docker compose -f Dashboard/docker-compose.yml config -q
docker compose -f WebSocket_Gate/docker-compose.yml config -q
```

`Nodejs_Broker`、`HAProxy_Gate/dynamic-backend`、`Dashboard/SpaceService` には `node:test` スイートがあります。パッケージディレクトリ内で `./run.test.bash` または `npm test` を実行し、`node:26` 内で実行してください。これらは `--experimental-test-module-mocks` を使用し、証明書、Valkey、HAProxy、ソケット、`openssl` をモックします（SpaceService には実際の `openssl` を使うエンドツーエンドケースもあり、`openssl` がない場合は自動的にスキップされます）。他のパッケージの `npm test` スクリプトは意図的に終了コード 1 で終了します。lint、型チェック、CI はありません。

## 認証

TLS クライアント証明書は `HAProxy_Gate` で終端されますが、認証はそれだけではありません。MQTT クライアントは MQTT 5 拡張認証も完了する必要があります:

1. クライアントは mTLS で `:8883` に接続します。
2. ブローカーは `CONNECT` に対して `AUTH` 理由コード `0x18`、メソッド `certchain`、ランダムなチャレンジで応答します。
3. クライアントは `authenticationData` が JSON である `AUTH` パケットを送信します:

   ```json
   {
     "cert": "-----BEGIN CERTIFICATE----- ...",
     "challenges": [
       {
         "data": { "challenge": "...", "timeStamp": "2026-11-04T..." },
         "signature": "base64 signature",
         "algorithm": "SHA256",
         "keyAddress": "base58(sha256(spki))"
       }
     ]
   }
   ```

4. ブローカーは `cert` の最初の PEM をリーフとして扱い、設定された信頼ルートと中間証明書バンドルを使ってルート優先でチェーンを再構築します。信頼された自己署名ルートを要求し、有効期限と各リンクを検証し、最後の証明書が提供されたリーフであることを要求します。
5. 各チャレンジについて、ブローカーは `challenge` がそのクライアントの保留中の値と一致すること、タイムスタンプが現在時刻から 5 分以内であること、署名が正確な `JSON.stringify({challenge,timeStamp})` バイトに対して有効であることを確認します。`keyAddress` は署名者証明書の SPKI DER に対する SHA-256 の Base58 です。実際にチャレンジに署名したキーのみが署名者として扱われます。保留中のチャレンジは単回使用で、各 `AUTH` 試行（成功・失敗を問わず）後に消費されるため、再生された応答は拒否されます。

`OutTest/client_mtls/index.js` と `follower.js` が現在の参照/テストクライアントです。`index.js` は `mqtts://mqtt-edge.wator.xyz:8883` をハードコードし、`./server_cert/server-root.crt`、`./client_cert/client.space.chain.ca.crt`、`./client_cert/client-space-leaf.key` を読み込みます。`follower.js` はチェックイン済みの `client-follower-leaf.{crt,key}` と `server-root.crt` を読み込みます。ホストの証明書ディレクトリをマウントして実行するには `OutTest/client_mtls/tc-lua_client_certs.bash` を使用してください。

### ACL

ブローカーは検証済みのルート優先チェーン内で Space の Top / Intermediate / Leaf 証明書を明示的に識別します。Top の上位に信頼された親証明書が必要で、CA/エンドエンティティの BasicConstraints が各ロールと一致し、Top が Intermediate を、Intermediate が Leaf を発行したことを再検証します。T/I/L はそれら正確な証明書の Base58 SHA-256 SPKI ハッシュから導出され、この `T→I→L` バインディングを提供できないチェーンは拒否されます。トピックは累積的です:

```text
<h1>/#
<h1>/<h2>/#
<h1>/<h2>/<h3>/#
```

- Space 1st-Level 証明書に証明書 ACL 拡張が書き込まれていない場合、または拡張が読み取れない・不正・`{T}` 名前空間を越える場合、Broker はデフォルトの ceiling ACL
  `{ version: 1, type: "ceiling", namespace: "{T}", pub: ["{T}/{I}/{L}/#"], sub: ["{T}/#"] }`
  を使用します。パブリッシュ権限は引き続き署名チャレンジで決まる階層上限に従います。
- サブスクリプションは証明書の `sub` 規則に一致する必要があります（利用可能な拡張がない場合はデフォルト `{T}/#`）。
- 最終的に有効な ACL は CONNACK の `userProperties.acl`（JSON）として返されます。

したがって、典型的なトピックは証明書の subject 名ではなく、Base58 公開鍵ハッシュに基づきます（例: `<space-hash>/<room-hash>/#`）。

セットアップページは MQTT ACL ルールテンプレートを証明書拡張 OID `1.3.6.1.4.1.99999.1.1`（UTF8 JSON）として Space 1st-Level CA 証明書に埋め込みます。`Dashboard/SpaceService` は CSR 内のその OID を検出し、ベース拡張ファイルから同じ OID を除去し、`-copy_extensions copy` を付けて署名することで CSR 拡張を発行証明書へコピーします。

Broker は `AUTH` 時に Space Top 証明書からこの拡張を読み取り、`version`、`type`、`namespace`、`pub`、`sub` を検証し、明示的な T/I/L バインディングから `{T}` / `{I}` / `{L}` を展開します（旧テンプレートの `{{top}}` / `{{intermediate}}` / `{{leaf}}` も互換対応）。`namespace` は T と一致し、各規則は `{T}` 名前空間内に収まる必要があります。拡張が読み取れない、不正である、または `{T}` 名前空間を越える場合は上記のデフォルト ACL へフォールバックします。Broker は `sub` 規則で `SUBSCRIBE` を強制し（`sub` 未宣言時はデフォルト `{T}/#`）、`pub` 規則と署名チャレンジで決まる階層上限の積集合で `PUBLISH` を検証し、さらに発行・購読・ローカル配信で `{T}` 名前空間境界を強制して Space 間配信を禁止します。そのため拡張で権限を広げることはできません。

## ルーティングとサービスディスカバリ

- `HAProxy_Gate/haproxy.cfg` は `:::8883` でクライアント mTLS を終端し、`tcp-request content lua.match_backend_by_dht` を実行します。
- `lua/mqtt_route.lua` は提示されたすべての証明書（リーフが先、次に送信された順のチェーン）の公開鍵をハッシュし、**最後**のハッシュを取り、XOR 距離が最小の `mqtt_backend_<nodeId>` を選択します。距離はデコードされた Base58 のハッシュ値全体に対して計算します。
- `Nodejs_Broker/redis_config.mjs` は `internal_cert/internal-server.crt` の SPKI PEM に対する SHA-256 の Base58 として `nodeId` を導出します。同じ値が HAProxy バックエンドのサフィックスと Valkey キーのサフィックスになります。
- `Nodejs_Broker/config.mjs` は `config.mqtt`（`host`、`port`）を Valkey に広告します。`HAProxy_Gate/dynamic-backend/` はそれらのレコードを読み、`HAProxy_Gate/backends/mqtt_backend_<nodeId>.cfg` を書き込み、HAProxy をリロードします。
- HAProxy バックエンドファイルが信頼できる情報源です。ランタイム API（`socat ... add backend/server`）で追加されたバックエンドは次のリロードで失われます。

### WebSocket_Gate ルーティング

`WebSocket_Gate` は `Dashboard/www` が使用するブラウザの `Sec-WebSocket-Protocol` 認証形式を実装しています:

```text
Sec-WebSocket-Protocol: mqtt, auth.<base64url token>, cert-leaf.<base64url DER>, cert-ca2.<base64url DER>, cert-ca1.<base64url DER>
```

- `CertAuth.mjs` は `auth.<base64url(json)>` と `cert-<label>.<base64url(der)>` サブプロトコルを解析します。トークンには `alg: ECDSA-P384-SHA384`、`ts`、`cid`、`payload`（`<cid>|<ts>`）、`sig`、DER チェーンが含まれます。
- `client_cert/client-root.crt` と `client_cert/ca_inter_bundle.crt` の信頼アンカーまでチェーンを再構築し、証明書の有効性とリンクを確認し、`payload` に対する ECDSA P-384/SHA-384 署名を検証し、現在時刻から 5 分以上ずれたタイムスタンプを拒否します。受け入れられたトークンはタイムスタンプウィンドウが切れるまで上限付きのプロセス内リプレイキャッシュに記録されるため、同じトークンは同一プロセス内で再利用できません。
- `calculateMqttBackendId()` は最上位の非自己署名中間証明書の SPKI DER を SHA-256 し、Base58 エンコードします。認証で返されたチェーンを使用し、未検証の証明書サブプロトコルは使いません。
- `MqttBackEnd.mjs` は起動時に `/usr/local/etc/haproxy/backends` のすべての `mqtt_backend_*.cfg` ファイルを読み込み、デコードされた Base58 ハッシュ全体の XOR 距離が最小のバックエンドを選択します。
- `MqttProxy.mjs` は選択されたバックエンドの最初の `server` エントリへ TCP/TLS 接続を開き、生の WebSocket バイナリフレームを双方向にリレーします。TLS バックエンドでは設定された CA で証明書チェーンを検証し、対端証明書から導出した nodeId がバックエンドのサフィックスと一致するかを確認します。検証を無効にするのは明示的に `verify none` が設定された場合のみです。

### クロスブローカー配信

`Nodejs_Broker` は Valkey pub/sub を使って複数のブローカープロセス間でメッセージをファンアウトします:

- パブリッシュが成功すると、`client_session.mjs` はローカル購読者へ転送し、トピック、base64 ペイロード、QoS、retain/dup フラグ、送信元 `nodeId` を含むエンベロープを `otmc:broker:message:forward` に発行します。
- すべてのブローカーがそのチャネルを購読します。ブローカーは自身の `nodeId` のエコーを無視し、`ClientTopic`/`ClientCollector` を使ってローカル購読者へ QoS 0 で配信します。
- サブスクライブ、アンサブスクライブ、切断イベントは `otmc:broker:subscription:update` に発行されます。ブローカーは `remoteSubscriptions` レジストリ（ワイルドカードマッチングヘルパー付き）を検査や将来のターゲットルーティング用に維持しますが、現在の配信はすべてのメッセージを全ブローカーへブロードキャストし、各ブローカーがローカルでフィルタします。
- ブローカーには依然として retained メッセージ、永続化、will、オフラインセッションはありません。転送されるパブリッシュは常に QoS 0 です。

## Valkey

本番環境では `ValKey-Cluster/` 配下の 3 つのホスト別デプロイを使用し、ルート compose の `valkey` サービスは使用しません。各デプロイは異なるホスト向けです（3 つとも `container_name: valkey-dts` を使用）。

`ValKey-Cluster/REDAME.MD`（ファイル名はスペルミス）の `valkey-cli --cluster create` コマンドでクラスタを一度だけ作成します。各ノードの `cluster-announce-hostname` はそのディレクトリ/ドメインと一致する必要があります。ノードは `6379` のみで TLS を提供し（`port 0`）、TLS 1.3 とクライアント証明書を使用します。

ブローカーと dynamic-backend が使用するキーとチャネル:

| キー / チャネル | 用途 | TTL / 更新 |
| --- | --- | --- |
| `otmc:broker:store:endpoints` | 広告されたブローカーエンドポイントのリスト。`host:port` で重複排除 | 24 時間 / 100 秒 |
| `otmc:broker:store:endpoint:<nodeId>` | ノードごとのエンドポイント詳細とクライアント数 | 60 秒 / 10 秒 |
| `otmc:broker:endpoint:update` | `dynamic-backend` が消費する pub/sub 通知 | 10 秒ごとの更新時 |
| `otmc:broker:subscription:update` | pub/sub のサブスクライブ/アンサブスクライブ/切断イベント | 各イベント時 |
| `otmc:broker:message:forward` | pub/sub のクロスブローカーメッセージファンアウト | 各パブリッシュ時 |

ルート compose の `valkey` サービスは古くなっています。バインド元の `./valkey/valkey.conf` がディレクトリであるため、設定どおりに起動できません。

## 設定とシークレット

- サービスは `/usr/local/etc/certs/{client_cert,server_cert,internal_cert,valkey-cluster}` 配下の絶対パスから証明書を読み込みます。ホスト上では `/opt/otmc-deploy/otmc.secret/broker/...` から来ます。
- ダッシュボード nginx は `wator.xyz` 用に `/watorvapor/ecdsa-cert/certbot/etc` も必要とします。
- `Nodejs_Broker/config.mjs` は `os.networkInterfaces()` を介して `tailscale0` のグローバル IPv6 アドレスから `config.mqtt.host` を導出し、ポート `18883` を使用し、Valkey の DNS 名と TLS オプション（`insecure: true` / `rejectUnauthorized: false` を含む）をハードコードします。Glide 形式の `config.valkey`（現在 `redis_config.mjs` では未使用）と、実際に使用される node-redis の `config.redis` クラスタ設定の両方を定義します。環境変数による上書きはありません。
- `HAProxy_Gate/dynamic-backend/config.mjs` は同じ Valkey ホスト/TLS と HAProxy の管理ソケットおよびバックエンドパスをハードコードします。
- `WebSocket_Gate/WebSocketToBroker` は `/usr/local/etc/certs/client_cert` の信頼アンカー、`/usr/local/etc/haproxy/backends`、UDS `/var/run/otmc/websocket.mqtt.sock` をハードコードします。`OTMC_DUMP_CERTS=1` で詳細な証明書ダンプを有効にします。
- `Dashboard/SpaceService` は `/usr/local/etc/certs/client_cert` と `/var/run/otmc` をハードコードします。`SIGN_TOKEN` は未使用です。
- `config.mqtt` アドレスは他のノードが `:18883` でダイヤルする先であるため、他のノードから到達可能である必要があります。

## ダッシュボード

### 静的 UI (`Dashboard/www`)

`Dashboard/www` はデプロイ済み UI であり、信頼できる情報源です。nginx によって直接提供され、Vite ビルドステップはありません。ページは CDN の Vue と Ant Design Vue を使用した手書きのスタンドアロン HTML です:

- `www/index.html` — MQTT-over-WebSocket ダッシュボード。
- `www/setup/index.html` — ロール選択。
- `www/setup/browser/{leader,follower}/index.html`
- `www/setup/edge/{leader,follower}/index.html`

`www/setup/browser/leader/` は CSR を `POST /api/v1/space/sign/client/space-1st-level` に投稿します。ブラウザ内でキーと CSR を生成し、Space 1st-Level CA 用の MQTT ACL 拡張も含めます。edge leader ページは `-addext` と `-copy_extensions copy` を使った `openssl` コマンドを生成します。その他のセットアップページはローカルでキーと CSR を生成し、follower ページはリーフとチェーンを IndexedDB にインポートできます。

メインダッシュボードはデフォルトで `wss://mqtt-browser.wator.xyz/mqtt` に接続します。接続前に IndexedDB（leader ストア優先、次に follower ストア）から 3 つの証明書とエクスポート不可のリーフ鍵を読み取り、次のサブプロトコルを追加します:

```text
Sec-WebSocket-Protocol: mqtt, auth.<base64url token>, cert-leaf.<base64url DER>, cert-ca2.<base64url DER>, cert-ca1.<base64url DER>
```

トークンは JSON で、`v`、`alg: ECDSA-P384-SHA384`、`ts`、`cid`、`payload`（`<cid>|<ts>`）、`sig`（base64url の生 ECDSA 署名）、`chain`（DER 証明書: リーフ → 2 次 CA → 1 次 CA）を含みます。接続ごとに `<clientId>|<timestamp>` を再署名します。ダッシュボードはブローカーの MQTT 5 `certchain` AUTH チャレンジにもリーフ鍵で `JSON.stringify({challenge,timeStamp})` を署名して対応します。

`WebSocket_Gate` はこのトークン形式を実装し、接続を選択されたブローカーバックエンドへルーティングします。その nginx ゲートは `:11443` でリッスンします。デフォルトのダッシュボード URL はポートを持たず、外部 DNS/リバースプロキシのマッピングに依存します。

### 署名 API (`Dashboard/SpaceService`)

`SpaceService/server.mjs` は `/var/run/otmc/space.api.sock` でリッスンします。ダッシュボードヘルパーではこれがホストの `/dev/shm/otmc-dashboard` です。ダッシュボード nginx は `/api/v1/space` を剥がした後、`/api/v1/space/*` をそこへプロキシします。

- 存在するプロファイルは `space-1st-level` のみです。
- CSR の CN は `^OTMC-Client_Intermediate_4_Space_1st_level_Cert$` に一致する必要があります。
- `client_cert/client-broker-inter.{crt,key}` と `client-space-top.{ext,srl}` で署名します。
- CSR に MQTT ACL OID `1.3.6.1.4.1.99999.1.1` が含まれる場合、ベース拡張ファイルからその OID を除去し、`openssl` に `-copy_extensions copy` を渡します。
- サービス内部の実際のルートは `/sign/client/space-1st-level` です。
- `GET /pow/challenge` はメモリ内に使い捨て・5 分有効の SHA-256 proof-of-work チャレンジを発行します（既定は先頭 18 ビットのゼロ、上限 10,000 件）。署名には `pow: { challenge, nonce }` が必要で、`SHA-256("<challenge>:<nonce>")` が少なくとも `difficulty` ビットの先頭ゼロを持つ必要があります。ブラウザ leader セットアップページは自動的に計算します。
- リクエストごとの作業ディレクトリは CSR の SHA-256 で命名され、一時 CSR/証明書/拡張ファイルは後で削除されます。
- `authenticateBearer` は現在 no-op で、`SIGN_TOKEN` は未使用のため、HTTP API に実際の認証はありません。

## 既知の制限

ブローカープロセス:

- retained メッセージ、永続化、will、オフラインセッションはありません。`UNSUBSCRIBE` はサポートされ、`UNSUBACK` 理由コード `0x00`（成功）または `0x11`（サブスクリプションが存在しない）を返します。
- 転送されるパブリッシュは常に QoS 0 です。QoS 2 は不完全で、`PUBREC` は送信されますが `PUBREL`/`PUBCOMP` は処理されません。
- `ClientSession` は `protocolVersion: 5` なしでパーサーを作成するため、単独の AUTH パケットは `mqtt-packet` に拒否される可能性があります。CONNECT は依然として解析されます。
- `ClientTopic.getSubscriptions()` は完全一致トピックの購読者が存在する場合にその購読者のみを返すため、その場合ワイルドカード購読者はメッセージを見逃します。重複するワイルドカードパターンは重複配信を引き起こす可能性があり、短いリテラル購読はプレフィックス一致として扱われます。クロスブローカー配信も同じメソッドを使用しますが、書き込み前にクライアント ID を重複排除します。
- `ClientAcl`、`ClientTopic`、`ClientCollector` は状態をモジュールレベルのマップに保存します。別インスタンス間で共有されます。
- `ClientSession.delete()` はクリーンアップエラーを捕捉してログに記録するため、クリーンアップ失敗がソケット close ハンドラから外へ投げられることはなくなりました。
- `RedisConfig.getConfig()` はプレースホルダーで、定期的なエンドポイント更新タイマーはシャットダウン時にクリアされません。
- クロスブローカー配信はすべてのメッセージを全ブローカーへブロードキャストし、`remoteSubscriptions` レジストリはターゲットルーティングに使用されません。

HAProxy:

- `dynamic-backend` はバックエンドを追加するだけです。`deleteBackend()` は存在しますが呼ばれません。廃止されたノードは `mqtt_backend_*.cfg` を保持し、ファイルを削除して HAProxy をリロードするまでルーティング候補に残ります。HAProxy に既に存在する nodeId はスキップされるため、同じノードのエンドポイントアドレス変更は cfg に書き込まれません。
- `mqtt_route.lua` の `REDIS_HOST`/`REDIS_PORT` 定数（`127.0.0.1:16379`）は未使用で古くなっています。ルーティングは現在 `core.backends` にあるバックエンドのみを見ます。
- 生成されたバックエンドファイルは `HAProxy_Gate/backends/.gitignore` で無視されます。決してコミットせず、`empty.cfg` のみを保持してください。
- `haproxy-syncbackend` compose サービスは Docker ソケットも CLI もないため、HAProxy をリロードできません。
- `backend_redis.mjs` と `pubsub_redis.mjs` はそれぞれ独自の Valkey クラスタ接続を作成し、両方が `otmc:broker:endpoint:update` を購読するため、エンドポイント更新ごとに Redis 読み取りが 2 回発生します。HAProxy 同期を実行するのは `pubsub_redis.mjs` のコールバックのみです。

WebSocket_Gate:

- バックエンド cfg ファイルはモジュールインポート時に一度だけ読み込まれます。`dynamic-backend` がバックエンドを追加した後はブリッジを再起動してください。`mqtt_backend_*.cfg` が 1 つも存在しない場合（クリーンチェックアウトには `empty.cfg` のみ）は起動時に例外が発生するため、ブリッジを起動するには少なくとも 1 つのバックエンドを検出する必要があります。
- `CertAuth.mjs` のリプレイキャッシュはプロセス内のメモリ状態です。ブリッジを再起動するとクリアされ、複数のブリッジプロセス間では共有されません。
- `server.mjs` には `your-secret-token` をチェックする未使用の `isValidToken()` があります。実際の認証は `auth.`/`cert-*` サブプロトコル検証です。
- その `npm test` スクリプトは終了コード 1 で終了します。

Dashboard / SpaceService:

- PoW チャレンジはプロセス内のメモリマップに保存されます。再起動すると未完了のチャレンジは失われ、複数の SpaceService プロセス間でも共有されません。
- `authenticateBearer` は no-op で `SIGN_TOKEN` は未使用です。署名 API をローカル nginx の外へ公開しないでください。PoW は悪用対策であり認証ではありません。
- `npm run dev` と `server.mjs` はリッスン前にソケットパスを削除します。クラッシュすると次回起動まで古いソケットが残ることがあります。
- nginx コンテナはホスト上に `/watorvapor/ecdsa-cert/certbot/etc` が必要です。
- `Dashboard/www` はコミット済みで直接提供されます。ビルドステップはありません。

テスト:

- `Nodejs_Broker/test/index.mjs` は UDS スモークテストにすぎません。`certchain` AUTH 交換なしで `mqtt+unix:///var/run/otmc/mqtt.sock` に接続するため、成功した CONNACK には到達しません。
- `Nodejs_Broker/test`、`OutTest/client_mtls` の手動スモーク/参照クライアントには独自の `package.json` があります。実行前にそこで `npm install` を実行してください。
- `Nodejs_Broker/test/README.md`、`HAProxy_Gate/dynamic-backend/test/README.md`、`Dashboard/SpaceService/test/README.md` がモックされるモジュールとテストで固定された挙動を説明しています。

## プロトタイプと計画中の作業

### `CXX_Broker`

`async_mqtt`、Boost.Asio、Clang modules を使用する C++26 MQTT サーバーです。compose では起動されません。CMake `4.2.0`（`ubuntu:26.04` ビルドイメージを使用）、Boost が必要で、GitHub から `async_mqtt` 10.3.0 を取得します:

```bash
cmake -S CXX_Broker -B build
cmake --build build -j
```

バイナリはハードコードされた `/dev/shm/mqtt/async_mqtt_broker.sock` でリッスンします。`main()` は引数を受け取らないため、`entrypoint.bash` の `--socket` フラグは無視されます。ルートの `build/` は無視対象の CMake/FetchContent ツリーです。リポジトリのソースとして扱わないでください。

## ライセンス

Peaceful MIT License（PML）。`LICENSE` を参照してください。

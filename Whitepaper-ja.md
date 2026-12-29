# OTMC Broker ホワイトペーパー

**オープンでパーミッションレスな MQTT ネットワーク**

OTMC（Open Trustless MQTT Cluster）は、小規模な IoT 環境向けに設計された、オープンで分散型の MQTT メッセージング基盤です。

誰でも中央集権的な登録や許可なしに、独自の MQTT Space を作成・運用できます。各 Space は独立した暗号学的な所有権、ID 管理、メッセージルーティング、アクセス制御を維持しつつ、共通の分散 MQTT ネットワークに参加します。

OTMC では、各 Space が **Top / Intermediate / Leaf の 3 層 ID・権限空間**を採用します。3 層の ID はすべて mTLS クライアント証明書の公開鍵の **SPKI SHA-256 フィンガープリントの Base58 エンコード**から生成され、MQTT Topic パスに直接マッピングされます。Broker は秘密鍵署名チャレンジによってノードが属する階層を確認し、階層に応じてパブリッシュ権限を付与します。Leaf ノードが Intermediate の秘密鍵を持たない場合、Intermediate ノードが **Leaf の ID に紐付けられ、スコープを限定し、有効期限を短くした**委任トークンを発行できます。Leaf は MQTT 5 の拡張認証（`AUTH`、理由コード `0x19`）でトークンを送信し、接続を切断せずにパブリッシュ権限を一時的に昇格できます。サブスクリプション権限は Space 内の基本権限としてデフォルトで `{Top}/#` が付与されます。Space オーナーはサブスクリプション規則を独自にカスタマイズし、パブリッシュ／サブスクリプション ACL 規則を Space 証明書のカスタム拡張フィールドに書き込むこともできます。Broker は `SUBSCRIBE` 時に証明書内蔵 ACL に従って検証を強制します。

---

## 主な機能

- **パーミッションレスな Space 作成** — 中央集権的なアカウント登録や管理者による承認なしに、誰でも MQTT Space を作成できます。
- **Space の独立性** — 各 Space は独立した信頼ドメイン、ルーティングドメイン、ポリシードメインであり、独自の認証局、デバイス ID、ACL、メッセージ名前空間を持ちます。
- **自己主権的な所有権** — 各 Space は独自の暗号学的な所有者 ID を持ちます。所有権と管理は Space オーナーが制御します。
- **独立した PKI** — 各 Space は独自の認証局とデバイス ID 階層を維持します。
- **3 層の ID・権限空間** — 各 Space は Top、Intermediate、Leaf の 3 層を含み、3 層の ID は証明書の公開鍵フィンガープリントから生成され、Topic パス `{Top}/{Intermediate}/{Leaf}/...` にマッピングされます。
- **公開鍵フィンガープリントによる Topic 名前空間** — 階層 ID は `Base58(SHA-256(SPKI_DER))` です。Base58 エンコードにより、MQTT Topic の区切り文字 `/` やワイルドカード `#`、`+` との衝突を避けます。
- **秘密鍵署名チャレンジ** — ノードは対応する階層の秘密鍵で Broker の署名チャレンジを完了し、その階層に属することを証明します。
- **階層別のパブリッシュ権限** — Leaf の秘密鍵チャレンジに成功すると `{Top}/{Intermediate}/{Leaf}/#` のパブリッシュ権限を取得し、Intermediate の秘密鍵チャレンジに成功すると `{Top}/{Intermediate}/#`、Top の秘密鍵チャレンジに成功すると `{Top}/#` を取得します。
- **基本サブスクリプション権限とカスタムサブスクリプション ACL** — Space 内のクライアントにはデフォルトで `{Top}/#` の基本サブスクリプション権限が付与されます。Space オーナーはサブスクリプション規則を独自にカスタマイズして Space 証明書のカスタム拡張フィールドに書き込むことができ、Broker は `SUBSCRIBE` 時に証明書内蔵 ACL に従って検証します。
- **委任署名による認可** — Intermediate の秘密鍵を持たない Leaf は、Intermediate ノードに委任トークンの発行を依頼できます。トークンは Leaf の ID、Topic スコープ、nonce、有効期限を紐付けます。
- **MQTT 5 の拡張認証と再認証** — `AUTH` パケット（理由コード `0x19 Re-authenticate`）により、接続を維持したまま新しい認証情報や委任トークンを提出し、Broker がその接続のパブリッシュ ACL を更新できます。
- **ID ベースのセキュリティ** — デバイス認証と MQTT アクセス制御は、暗号学的な ID と証明書に基づいて行われます。
- **Space ベースのルーティング** — メッセージは認証済みクライアント証明書チェーンから識別された Space に従ってルーティングされます。ある Space に属するメッセージが別の Space に配信されることはありません。
- **Space ベースの ACL** — アクセス制御は Space 単位で定義され、Broker が PUBLISH と SUBSCRIBE の両方に対して強制します。パブリッシュ権限は階層チャレンジによって決定され、サブスクリプション権限はデフォルトで `{Top}/#` が付与され、Space 証明書内蔵 ACL によってカスタマイズできます。
- **証明書内蔵 ACL** — Space のパブリッシュ／サブスクリプション ACL は Space 証明書内のカスタム X.509 拡張フィールド（OID `1.3.6.1.4.1.99999.1.1`、UTF-8 JSON）に保存されます。ACL は Space ID とともに署名され、Space 証明書ファイルとともに保存・伝達されるため、証明書チェーンを無効にせずに改ざんすることはできません。
- **分散 MQTT クラスター** — 複数の Broker ノード間でのメッセージルーティングと通信のために設計され、ノード間では Space 単位で分離されたチャネルを使用します。
- **オープンな参加** — 独立した開発者や IoT プロジェクトがネットワークに参加できます。

---

## 非目標

- **大規模 IoT ではない** — OTMC は小規模で独立して管理される IoT 環境向けに設計されています。各 Space の一般的な構成は約 10 台のデバイスで、推奨上限は 100 台のデバイスです。
- **中央集権的な ID プロバイダーではない** — OTMC は中央集権的な ID プロバイダーやテナント登録に依存しません。各 Space が独自の ID、証明書、アクセスポリシーを独立して管理します。
- **中央集権的な ACL データベースではない** — OTMC は中央集権的な ACL データベースに依存しません。各 Space の ACL はその証明書に埋め込まれており、Broker は中央集権的なデータベースなしで個々の Space のポリシーを適用できます。
- **所有権の移転なし** — 現在の OTMC 設計は、Space オーナーキーの復旧や所有権の移転をサポートしません。所有権は暗号学的に制御されます。
- **複雑な ID 管理ではない** — OTMC は ID とアクセス管理をシンプルにすることを目指します。各 Space は独立した信頼ドメイン、ルーティングドメイン、ポリシードメインであり、複雑な中央集権的 ID 管理を回避します。
- **複雑なメッセージルーティングではない** — OTMC のメッセージルーティングは Space の ID と ACL に基づき、複雑な中央集権的ルーティングポリシーを回避します。各 Space 内のメッセージは厳密に分離され、セキュリティとプライバシーを確保します。
- **MQTT 5 プロトコル** — OTMC は MQTT 5 プロトコルを使用します。
  - サポート: QoS 0
  - サポート: 署名チャレンジと権限更新のための MQTT 5 拡張認証（`AUTH` パケット）
  - 非サポート: QoS 1、QoS 2、遺言メッセージなどの機能

---

## アーキテクチャ

### 静的アーキテクチャ

```mermaid
flowchart TB
    subgraph Spaces["MQTT クライアント"]
        direction LR
        subgraph SP1["Space 1\nTop / Intermediate / Leaf の 3 層\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C1a["Client 1-A"] <-->|ACL に基づき相互通信| C1b["Client 1-B"]
        end
        subgraph SP2["Space 2\nTop / Intermediate / Leaf の 3 層\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C2a["Client 2-A"] <-->|ACL に基づき相互通信| C2b["Client 2-B"]
        end
        subgraph SP3["Space 3\nTop / Intermediate / Leaf の 3 層\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C3a["Client 3-A"] <-->|ACL に基づき相互通信| C3b["Client 3-B"]
        end
        subgraph SP4["Space 4\nTop / Intermediate / Leaf の 3 層\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C4a["Client 4-A"] <-->|ACL に基づき相互通信| C4b["Client 4-B"]
        end
        subgraph SP5["Space 5\nTop / Intermediate / Leaf の 3 層\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C5a["Client 5-A"] <-->|ACL に基づき相互通信| C5b["Client 5-B"]
        end
        subgraph SP6["Space 6\nTop / Intermediate / Leaf の 3 層\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C6a["Client 6-A"] <-->|ACL に基づき相互通信| C6b["Client 6-B"]
        end
    end

    subgraph BrokerCluster["MQTT Broker オープン＋パーミッションレス クラスター"]
        direction LR
        B1["Broker ノード 1"]
        B2["Broker ノード 2"]
        B3["Broker ノード 3"]
        B4["Broker ノード 4"]
        B5["Broker ノード 5"]
    end

    subgraph RedisCluster["Valkey / Redis クラスター"]
        direction LR
        R1["Valkey ノード 1"]
        R2["Valkey ノード 2"]
        R3["Valkey ノード 3"]
    end

    SP1 -->|mTLS,\nSpace 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B1
    SP2 -->|mTLS,\nSpace 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B2
    SP3 -->|mTLS,\nSpace 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B3
    SP4 -->|mTLS,\nSpace 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B4
    SP5 -->|mTLS,\nSpace 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B5
    SP6 -->|mTLS,\nSpace 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B5

    B1 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R1
    B2 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R2
    B3 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R3
    B4 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R1
    B5 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R2

    style Spaces fill:#FAFAFA,stroke:#888,stroke-width:2px,color:#333
    style BrokerCluster fill:#E8F4FD,stroke:#2A7,stroke-width:2px,color:#035
    style RedisCluster fill:#FDEDE8,stroke:#D63,stroke-width:2px,color:#830
```

### 3 層の ID・権限空間

各 Space は内部で 3 層の ID 構造を採用します:

```text
Space（Top）
  │
  ├── Intermediate
  │     ├── Leaf
  │     ├── Leaf
  │     └── ...
  │
  └── Intermediate
        └── Leaf
```

3 層の ID は証明書の公開鍵フィンガープリントから生成されます:

```text
T = Base58( SHA-256( SPKI_DER(top 公開鍵) ) )
I = Base58( SHA-256( SPKI_DER(intermediate 公開鍵) ) )
L = Base58( SHA-256( SPKI_DER(leaf 公開鍵) ) )
```

- 証明書全体ではなく **SPKI DER 公開鍵**をハッシュすることで、証明書の更新による Topic 階層の変化を避けます。
- Bitcoin Base58 アルファベット `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz` を使用します。`0 O I l + / =` を含まず、MQTT Topic の区切り文字 `/` やワイルドカード `#`、`+` と衝突しません。
- MQTT Topic は大文字と小文字を区別するため、Broker とクライアントは Base58 ID の大文字小文字を正規化してはいけません。
- 少なくとも 160 bit（20 バイト）のフィンガープリントを保持することを推奨します。切り詰める場合は、ネットワーク全体で統一した切り詰め規則を使用する必要があります。

Topic パスは階層 ID のパスそのものです:

```text
{T}/{I}/{L}/telemetry
{T}/{I}/{L}/cmd
{T}/{I}/line1/status
{T}/global/announcement
```

権限ツリー:

```text
{T}/#                       ← Top の秘密鍵チャレンジに成功
└── {T}/{I}/#               ← Intermediate の秘密鍵チャレンジに成功
    └── {T}/{I}/{L}/#       ← Leaf の秘密鍵チャレンジに成功
```

> 注意: `#` は ACL のマッチパターンにのみ現れ、実際の PUBLISH Topic に `#` を含めることはできません。

パブリッシュ権限は秘密鍵署名チャレンジで証明された階層によって決定されます。一方、サブスクリプション権限はデフォルトで Space レベルの基本権限 `{T}/#` が付与されます。Space オーナーは Space 証明書のカスタム拡張フィールドにカスタム ACL を書き込み、サブスクリプション範囲を狭めたり調整したりできます（たとえば `{T}/{I}/#` や `{T}/{I}/{L}/#` に狭める）。Broker は証明書内蔵 ACL に従って検証を強制します。

### 階層の紐付けと信頼

公開鍵フィンガープリントは「自分がこの公開鍵である」ことだけを証明し、`I` が `T` に属することや `L` が `I` に属することを**証明しません**。階層の紐付けは、次のいずれかによって証明する必要があります:

- Space 証明書チェーン: Top 証明書が Intermediate 証明書を発行し、Intermediate 証明書が Leaf 証明書を発行する
- Space レジストリ: Broker が `T → I → L` の認可記録を維持する
- 上位秘密鍵による署名: Top が `I` の公開鍵フィンガープリントに署名し、Intermediate が `L` の公開鍵フィンガープリントに署名する

Broker は認証段階で次のすべてを検証する必要があります:

1. 現在の mTLS 証明書の公開鍵フィンガープリントの Base58 値が、Topic の対応する階層 ID と一致すること
2. その階層 ID が実際に親階層に属すること
3. 証明書チェーンまたはレジストリの記録が改ざんされていないこと

### Space 証明書の発行（ユースケース図）

```mermaid
flowchart TB
    Owner["👤 Space オーナー"]
    Device["🔌 デバイス"]
    Service["⚙️ SpaceService"]
    Broker["📡 Broker ノード"]

    subgraph System["Space 証明書の発行"]
        direction TB
        Create(["Space を作成<br/>パブリッシュとサブスクリプション ACL を定義"])
        Issue(["Space 証明書を発行<br/>ACL を埋め込み<br/>デフォルトサブスクリプション {T}/#"])
        Provision(["証明書を<br/>デバイスに配布"])
        Connect(["証明書チェーンを検証<br/>証明書内蔵 ACL を読み込み<br/>ACL を強制"])
    end

    Owner --> Create
    Create -.->|include| Issue
    Service -.->|support| Issue
    Issue -.->|include| Provision
    Owner --> Provision
    Provision -.->|include| Connect
    Device --> Connect
    Broker -.->|support| Connect
```

### 署名チャレンジと権限昇格（UML シーケンス図）

```mermaid
sequenceDiagram
    autonumber
    participant D as Leaf デバイス
    participant B as Broker
    participant V as Valkey クラスター

    D->>B: mTLS CONNECT（証明書の公開鍵フィンガープリント = L）
    B->>B: 証明書チェーンから Space T と階層 L を識別
    B-->>D: AUTH チャレンジ（nonce, method）
    D->>B: AUTH 応答（leaf 秘密鍵署名）
    B->>B: 署名を検証し leaf 秘密鍵の所持を確認
    B-->>D: CONNACK Success<br/>PUB ACL = {T}/{I}/{L}/#<br/>SUB ACL = 証明書内蔵 ACL / デフォルト {T}/#
    D->>B: PUBLISH {T}/{I}/{L}/telemetry
    B->>B: Leaf パブリッシュ ACL で検証
    D->>B: SUBSCRIBE {T}/{I}/telemetry
    B->>B: 証明書内蔵サブスクリプション ACL で検証
    B->>V: Space T の分離チャネルに公開
    V-->>B: 同一 Space のサブスクライバーへ配信
```

### Intermediate 秘密鍵チャレンジによる権限昇格

```mermaid
sequenceDiagram
    autonumber
    participant I as Intermediate ノード
    participant B as Broker

    I->>B: mTLS CONNECT（証明書の公開鍵フィンガープリント = I）
    B-->>I: AUTH チャレンジ（nonce, method）
    I->>B: AUTH 応答（intermediate 秘密鍵署名）
    B->>B: 署名を検証し I が T に属することを確認
    B-->>I: CONNACK Success<br/>PUB ACL = {T}/{I}/#<br/>SUB ACL = 証明書内蔵 ACL / デフォルト {T}/#
    I->>B: PUBLISH {T}/{I}/line1/status
    B->>B: Intermediate ACL で検証し通過
```

### Leaf 委任署名: Intermediate 秘密鍵がない場合の一時的な権限昇格

```mermaid
sequenceDiagram
    autonumber
    participant L as Leaf ノード
    participant I as Intermediate ノード
    participant B as Broker

    L->>I: 委任署名を要求<br/>subject=L, scope={T}/{I}/#, nonce=N1, exp=T1
    I->>I: intermediate 秘密鍵で delegation token に署名
    I-->>L: delegation token
    L->>B: AUTH（Reason=0x19 Re-authenticate）<br/>delegation token を送信
    B->>B: 検証:<br/>- H(pubI)==I かつ I は T に属する<br/>- H(pubLeaf)==L かつ L は I に属する<br/>- intermediate 署名が有効<br/>- scope が権限を超えていない<br/>- nonce/exp が有効
    B-->>L: AUTH Success
    B->>B: この接続の PUB ACL を一時的に更新<br/>= {T}/{I}/#（有効期限付き）
    L->>B: PUBLISH {T}/{I}/line1/status
    B->>B: 一時 ACL で検証し通過
```

委任トークンの推奨構造:

```text
delegation = Sign_intermediate(
  version        = "otmc-acl-delegation/v1",
  audience       = broker_id,
  top            = T,
  intermediate   = I,
  subjectLeaf    = L,
  clientId       = <現在の MQTT client_id>,
  scope          = "{T}/{I}/#",   // またはより狭く: {T}/{I}/{L}/#
  nonce          = <Broker チャレンジ nonce>,
  issuedAt       = <タイムスタンプ>,
  expiresAt      = <短い有効期限>,
  purpose        = "publish_delegation"
)
```

セキュリティ制約:

- 委任トークンは現在の Leaf の `clientId` と公開鍵フィンガープリント `L` に紐付け、他のノードによるなりすましを防ぐ必要があります。
- `scope` は `{T}/{I}/#` を超えてはなりません。Intermediate が委任を利用して Top 権限を譲渡することはできません。
- 委任チェーンは 1 段のみとすることを推奨します。Intermediate から Leaf への委任のみを許可し、Leaf からの再委任は許可しません。
- 委任トークンの有効期限は短くし、権限の取り消しを容易にする必要があります。
- Broker はその Intermediate が当該 Leaf への委任を許可されているかを検証する必要があります（Space ACL の委任ポリシーフィールドで宣言できます）。

### メッセージルーティングと ACL 強制（UML シーケンス図）

```mermaid
sequenceDiagram
    autonumber
    participant DA as Space A のデバイス
    participant G as mTLS ゲートウェイ
    participant BA as Broker ノード A
    participant V as Valkey クラスター
    participant BB as Broker ノード B
    participant DB as Space A のデバイス

    DA->>G: mTLS で MQTT CONNECT
    G->>G: 証明書チェーンから Space A と階層を識別
    G->>BA: Space A に従って接続をルーティング
    BA->>BA: デバイスを認証し Space 証明書内蔵 ACL を読み込み
    DA->>BA: {T}/{I}/{L}/topic を PUBLISH
    BA->>BA: 階層パブリッシュ ACL で PUBLISH を検証
    BA->>V: Space A 分離チャネルに公開
    V-->>BB: 同一 Space のみに配信
    BB->>BB: Space 証明書内蔵サブスクリプション ACL で SUBSCRIBE を検証
    BB-->>DB: Space A 内で MQTT PUBLISH を配信
    Note over BA,BB: メッセージは所属 Space の境界を越えない
```

各 Space は独立した信頼ドメイン、ルーティングドメイン、ポリシードメインです。その証明書階層、ACL、メッセージ名前空間は他の Space から分離されています。Space オーナーは、中央集権的な ID プロバイダーに依存せずに、独自の ID、証明書、アクセスポリシーを管理します。

---

## ID と権限モデル

### 3 層のパブリッシュ権限

| 証明方法 | パブリッシュ ACL パターン | 説明 |
|---|---|---|
| Leaf の秘密鍵署名チャレンジに成功 | `{T}/{I}/{L}/#` | 自分の Leaf 範囲のみパブリッシュ可能 |
| Intermediate の秘密鍵署名チャレンジに成功 | `{T}/{I}/#` | Intermediate 範囲全体をパブリッシュ可能 |
| Top の秘密鍵署名チャレンジに成功 | `{T}/#` | Space 全体をパブリッシュ可能 |
| Leaf + Intermediate 委任トークン | `{T}/{I}/#` またはより狭い範囲 | 有効期限付きの一時的な昇格 |

### サブスクリプション権限と証明書内蔵 ACL

OTMC はパブリッシュ権限とサブスクリプション権限を分けてモデリングします:

- **パブリッシュ権限**は秘密鍵署名チャレンジによって階層ごとに決定され、Leaf / Intermediate / Top はそれぞれ `{T}/{I}/{L}/#`、`{T}/{I}/#`、`{T}/#` を取得します。
- **基本サブスクリプション権限**は Space 内のクライアントにデフォルトで `{T}/#` として付与され、Space 境界を越えずにこの Space の名前空間内の任意の Topic をサブスクライブできます。
- **カスタムサブスクリプション権限**は Space オーナーが定義します。Space を作成して Space 証明書を発行する際、パブリッシュ／サブスクリプション ACL を Space 証明書のカスタム X.509 拡張フィールド（OID `1.3.6.1.4.1.99999.1.1`、UTF-8 JSON）に書き込みます。ACL は証明書とともに署名され Space 証明書ファイルに保存されるため、証明書チェーンを壊さずに改ざんすることはできません。
- Broker は認証時にクライアントが送信した証明書チェーンからこの拡張を読み込んで ACL をロードします。`SUBSCRIBE` は証明書内蔵のサブスクリプション規則に一致する必要があり、一致しない場合は `SUBACK 0x87 Not authorized` を返します。カスタム規則は `{T}` 名前空間内にのみ存在でき、他の Space に権限を拡張することはできません。

証明書内蔵 ACL の例（プレースホルダー `{T}` / `{I}` / `{L}` は Broker が証明書チェーンの公開鍵フィンガープリントから埋めます。`sub` 規則が宣言されていない場合はデフォルトで `{T}/#` を使用します）:

```json
{
  "version": 1,
  "type": "ceiling",
  "namespace": "{T}",
  "pub": ["{T}/{I}/{L}/#"],
  "sub": ["{T}/#"]
}
```

Space オーナーは `sub` をより狭いパターン（たとえば `["{T}/{I}/#"]` や `["{T}/{I}/{L}/#"]`）に変更してサブスクリプション範囲を制限できます。ACL を変更するには新しい拡張フィールドを持つ Space 証明書を再発行する必要があり、クライアントが再接続または再認証した後に新しい証明書の ACL が有効になります。

### 権限更新フロー

1. **初回接続**: mTLS ハンドシェイクで証明書の秘密鍵所持を証明します。Broker は証明書チェーンから `T/I/L` を計算し Topic パスと照合し、Space 証明書のカスタム拡張フィールドから ACL を読み込みます。MQTT 5 拡張認証で署名チャレンジを追加し、ノードが対応する階層の秘密鍵を実際に保持していることを確認できます。`CONNACK` 後にパブリッシュ権限とサブスクリプション権限（サブスクリプションはデフォルト `{T}/#`、または証明書内蔵のカスタムサブスクリプション ACL）が付与されます。
2. **権限昇格**: Intermediate が発行した委任トークンを受け取った Leaf は、`AUTH` パケット（理由コード `0x19 Re-authenticate`）でトークンを主体的に送信します。Broker の検証に成功すると、その接続の一時的なパブリッシュ ACL を更新します。
3. **権限の取り消し**: 委任トークンの有効期限切れ、接続の切断、または再度の `AUTH` による低権限への更新によって、一時 ACL は無効になります。

### MQTT 5 拡張認証との対応関係

| MQTT 5 要素 | OTMC での用途 |
|---|---|
| `CONNECT` の `Authentication Method` | Space が使用するチャレンジ方式を宣言 |
| `AUTH` 理由コード `0x18 Continue authentication` | チャレンジ・レスポンス交換を継続 |
| `AUTH` 理由コード `0x19 Re-authenticate` | クライアントが主体的に再認証を開始し、新しいチャレンジ応答または委任トークンを送信 |
| `CONNACK` / `AUTH` 成功 | Broker がその接続のパブリッシュ ACL と証明書内蔵 ACL に基づくサブスクリプション ACL を更新 |

制約:

- 再認証には、初回 `CONNECT` と同じ `Authentication Method` を使用する必要があります。
- 再認証はクライアントが主体的に開始します。Broker からクライアントに再認証を要求することはできません。
- 再認証に失敗した場合、エラーコード付きの `DISCONNECT` を送信し、接続を閉じる必要があります。
- 再認証に成功すると新しい認証情報と現在の証明書チェーンに従って ACL が更新されます。そのため委任トークンは対象の `scope` を明示的に含み、権限が意図せず消去または拡大されないようにする必要があります。

---

## Space の設計思想

OTMC は、小規模で独立して管理される IoT 環境に焦点を当てています。

- 一般的な構成：1 つの Space あたり約 10 台のデバイス。
- 推奨上限：1 つの Space あたり 100 台のデバイス。
- 独立した所有権と PKI 管理。
- 独立した Space 単位の ACL とメッセージルーティング。
- 中央集権的なアカウントやテナント登録は不要。
- シンプルな ID とアクセス管理。
- 同じ Space は同じ Broker ノードにルーティングされ、ノード間通信が削減されます。
- 各 Space は Top / Intermediate / Leaf の 3 層 ID を採用し、Topic パスは公開鍵フィンガープリントのパスそのものです。
- 階層の権限は秘密鍵署名チャレンジで取得します。Leaf が Intermediate の秘密鍵を持たない場合は、委任トークンによって一時的に権限を昇格できます。

各 Space 証明書はカスタム X.509 拡張フィールドに Space ACL（パブリッシュとサブスクリプションの規則を含む）を保持します。カスタムサブスクリプション規則が書き込まれていない場合、サブスクリプション権限はデフォルトで基本権限 `{T}/#` となります。Space オーナーは証明書内でサブスクリプション ACL を独自にカスタマイズできます。そのため ACL は Space ID に結び付けられ、証明書チェーンとともに伝搬します。Broker は中央集権的な ACL データベースなしで各 Space のポリシーを適用できます。

Space の所有権は暗号学的に制御されます。現在の設計では、オーナーキーの復旧と所有権の移転は意図的にサポートされていません。

---

## 技術スタック

- **ランタイム：** Node.js
- **メッセージプロトコル：** MQTT 5
- **分散メッセージング：** Valkey / Redis Pub/Sub
- **ルーティング：** Space ベースのメッセージルーティング
- **アクセス制御：** Space 証明書のカスタム拡張フィールドに内蔵された、Space と 3 層 ID に基づくパブリッシュ／サブスクリプション ACL。サブスクリプションはデフォルトで基本権限 `{T}/#`、証明書内でカスタマイズ可能
- **ID 識別子：** `Base58(SHA-256(SPKI_DER))` 公開鍵フィンガープリント
- **権限昇格：** 秘密鍵署名チャレンジ + Intermediate 委任署名 + MQTT 5 `AUTH` 再認証
- **セキュリティ：** TLS / mTLS / PKI / X.509
- **ID：** Space ベースの暗号学的 ID
- **Dashboard：** Vue.js / Vite

---

## プロジェクトのビジョン

OTMC は、安全な IoT メッセージング基盤をオープンで利用しやすいものにすることを目指します。

すべてのデバイスとテナントを管理する中央集権的なプラットフォームに依存する代わりに、OTMC は独立した Space が共有メッセージングネットワーク内で独自の ID、ACL、信頼関係を確立できるようにし、各 Space を分離します。

**あなたの Space を作る。あなたの ID を所有する。あなたのデバイスをつなぐ。**

---

## プロジェクト

GitHub: https://github.com/WatorVapor/otmc.broker

---

## 付録：用語集

| 用語 | 意味 |
|---|---|
| Space | 独立した信頼ドメイン、ルーティングドメイン、ポリシードメイン。Top 層に対応 |
| Top | Space の最上位 ID。パブリッシュ範囲 `{T}/#` |
| Intermediate | 中間層 ID。パブリッシュ範囲 `{T}/{I}/#` |
| Leaf | リーフデバイス ID。パブリッシュ範囲 `{T}/{I}/{L}/#` |
| T / I / L | Top / Intermediate / Leaf の公開鍵フィンガープリント Base58 ID |
| 署名チャレンジ | Broker が nonce を送り、ノードが対応する階層の秘密鍵で署名して所持を証明する仕組み |
| 委任トークン | Intermediate が秘密鍵で署名する、Leaf とスコープを紐付けた短期認可証明書 |
| 再認証 | クライアントが `AUTH(0x19)` を通じて主体的に行う権限更新フロー |
| サブスクリプション ACL | サブスクライブ可能な Topic 範囲を制御する。デフォルトの基本権限は `{T}/#` で、Space 証明書内蔵 ACL でカスタマイズ可能 |
| 証明書内蔵 ACL | Space 証明書のカスタム拡張フィールド（OID `1.3.6.1.4.1.99999.1.1`、UTF-8 JSON）に保存されたパブリッシュ／サブスクリプション規則 |

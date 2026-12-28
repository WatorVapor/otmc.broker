# OTMC Broker

**オープンでパーミッションレスな MQTT ネットワーク**

OTMC（Open Trustless MQTT Cluster）は、小規模な IoT 環境向けに設計された、オープンで分散型の MQTT メッセージング基盤です。

誰でも中央集権的な登録や許可なしに、独自の MQTT Space を作成・運用できます。各 Space は独立した暗号学的な所有権、ID 管理、メッセージルーティング、アクセス制御を維持しつつ、共通の分散 MQTT ネットワークに参加します。

## 主な機能

- **パーミッションレスな Space 作成** — 中央集権的なアカウント登録や管理者による承認なしに、誰でも MQTT Space を作成できます。
- **Space の独立性** — 各 Space は独立した信頼ドメイン、ルーティングドメイン、ポリシードメインであり、独自の認証局、デバイス ID、ACL、メッセージ名前空間を持ちます。
- **自己主権的な所有権** — 各 Space は独自の暗号学的な所有者 ID を持ちます。所有権と管理は Space オーナーが制御します。
- **独立した PKI** — 各 Space は独自の認証局とデバイス ID 階層を維持します。
- **ID ベースのセキュリティ** — デバイス認証と MQTT アクセス制御は、暗号学的な ID と証明書に基づいて行われます。
- **Space ベースのルーティング** — メッセージは認証済みクライアント証明書チェーンから識別された Space に従ってルーティングされます。ある Space に属するメッセージが別の Space に配信されることはありません。
- **Space ベースの ACL** — アクセス制御は Space 単位で定義され、Broker が PUBLISH と SUBSCRIBE の両方に対して強制します。
- **証明書内蔵 ACL** — Space ACL は Space 証明書内のカスタム X.509 拡張フィールド（OID `1.3.6.1.4.1.99999.1.1`、UTF-8 JSON）に保存されます。ACL は Space ID とともに署名されるため、証明書チェーンを無効にせずに改ざんすることはできません。
- **分散 MQTT クラスター** — 複数の Broker ノード間でのメッセージルーティングと通信のために設計され、ノード間では Space 単位で分離されたチャネルを使用します。
- **オープンな参加** — 独立した開発者や IoT プロジェクトがネットワークに参加できます。

## 非目標

- **大規模 IoT ではない** — OTMC は小規模で独立して管理される IoT 環境向けに設計されています。各 Space の一般的な構成は約 10 台のデバイスで、推奨上限は 100 台のデバイスです。
- **中央集権的な ID プロバイダーではない** — OTMC は中央集権的な ID プロバイダーやテナント登録に依存しません。各 Space が独自の ID、証明書、アクセスポリシーを独立して管理します。
- **中央集権的な ACL データベースではない** — OTMC は中央集権的な ACL データベースに依存しません。各 Space の ACL はその証明書に埋め込まれており、Broker は中央集権的なデータベースなしで個々の Space のポリシーを適用できます。
- **所有権の移転なし** — 現在の OTMC 設計は、Space オーナーキーの復旧や所有権の移転をサポートしません。所有権は暗号学的に制御されます。
- **複雑な ID 管理ではない** — OTMC は ID とアクセス管理をシンプルにすることを目指します。各 Space は独立した信頼ドメイン、ルーティングドメイン、ポリシードメインであり、複雑な中央集権的 ID 管理を回避します。
- **複雑なメッセージルーティングではない** — OTMC のメッセージルーティングは Space の ID と ACL に基づき、複雑な中央集権的ルーティングポリシーを回避します。各 Space 内のメッセージは厳密に分離され、セキュリティとプライバシーを確保します。
- **MQTT 5 プロトコル** — OTMC は MQTT 5 プロトコルを使用します。
    - サポート: QoS 0
    - 非サポート: QoS 1、QoS 2、遺言メッセージ、プロパティなどの機能

## アーキテクチャ

### 静的アーキテクチャ

```mermaid
flowchart TB
    subgraph Spaces["MQTT クライアント"]
        direction LR
        subgraph SP1["クライアント Space 1 \n 同一の Space トップ証明書が\nすべてのクライアント証明書を発行\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C1a["Client 1-A"] <-->|ACL に基づき相互通信| C1b["Client 1-B"]
        end
        subgraph SP2["クライアント Space 2\n 同一の Space トップ証明書が\nすべてのクライアント証明書を発行\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C2a["Client 2-A"] <-->|ACL に基づき相互通信| C2b["Client 2-B"]
        end
        subgraph SP3["クライアント Space 3\n 同一の Space トップ証明書が\nすべてのクライアント証明書を発行\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C3a["Client 3-A"] <-->|ACL に基づき相互通信| C3b["Client 3-B"]
        end
        subgraph SP4["クライアント Space 4\n 同一の Space トップ証明書が\nすべてのクライアント証明書を発行\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C4a["Client 4-A"] <-->|ACL に基づき相互通信| C4b["Client 4-B"]
        end
        subgraph SP5["クライアント Space 5\n 同一の Space トップ証明書が\nすべてのクライアント証明書を発行\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C5a["Client 5-A"] <-->|ACL に基づき相互通信| C5b["Client 5-B"]
        end
        subgraph SP6["クライアント Space 6\n 同一の Space トップ証明書が\nすべてのクライアント証明書を発行\n証明書チェーンによる Space 管理と隔離"]
            direction TB
            C6a["Client 6-A"] <-->|ACL に基づき相互通信| C6b["Client 6-B"]
        end

        %% Space 間は ACL に基づき隔離（水平隣接、破線）
        %%SP1 <-.->|ACL に基づき隔離| SP4
        %%SP2 <-.->|ACL に基づき隔離| SP3
        %%SP3 <-.->|ACL に基づき隔離| SP4
        %%SP4 <-.->|ACL に基づき隔離| SP5
        %%SP5 <-.->|ACL に基づき隔離| SP6


    end

    subgraph BrokerCluster["MQTT Broker オープン＋パーミッションレス クラスター"]
        direction LR
        B1["Broker ノード 1"]
        B2["Broker ノード 2"]
        B3["Broker ノード 3"]
        B4["Broker ノード 4"]
        B5["Broker ノード 5"]
    end

    subgraph RedisCluster["Redis クラスター"]
        direction LR
        R1["Redis ノード 1"]
        R2["Redis ノード 2"]
        R3["Redis ノード 3"]
    end

    SP1 -->|mTLS,\n Space 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B1
    SP2 -->|mTLS,\n Space 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B2
    SP3 -->|mTLS,\n Space 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B3
    SP4 -->|mTLS,\n Space 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B4
    SP5 -->|mTLS,\n Space 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B5
    SP6 -->|mTLS,\n Space 証明書の公開鍵に基づき\nBroker へルーティング\nMQTT の ACL を割り当て| B5

    B1 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R1
    B2 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R2
    B3 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R3
    B4 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R1
    B5 --> |Broker ノード発見\nBroker 間の少量メッセージ通信|R2

    style Spaces fill:#FAFAFA,stroke:#888,stroke-width:2px,color:#333
    style BrokerCluster fill:#E8F4FD,stroke:#2A7,stroke-width:2px,color:#035
    style RedisCluster fill:#FDEDE8,stroke:#D63,stroke-width:2px,color:#830

    style SP1 fill:#FFE0E0,stroke:#D33,stroke-width:2px,color:#900
    style SP2 fill:#E0F0FF,stroke:#36C,stroke-width:2px,color:#036
    style SP3 fill:#E0FFE0,stroke:#3A3,stroke-width:2px,color:#060
    style SP4 fill:#FFF4D0,stroke:#C90,stroke-width:2px,color:#850
    style SP5 fill:#F0E0FF,stroke:#93C,stroke-width:2px,color:#509
    style SP6 fill:#E0FFFF,stroke:#099,stroke-width:2px,color:#066

    style C1a fill:#FFE0E0,stroke:#D33
    style C1b fill:#FFE0E0,stroke:#D33
    style C2a fill:#E0F0FF,stroke:#36C
    style C2b fill:#E0F0FF,stroke:#36C
    style C3a fill:#E0FFE0,stroke:#3A3
    style C3b fill:#E0FFE0,stroke:#3A3
    style C4a fill:#FFF4D0,stroke:#C90
    style C4b fill:#FFF4D0,stroke:#C90
    style C5a fill:#F0E0FF,stroke:#93C
    style C5b fill:#F0E0FF,stroke:#93C
    style C6a fill:#E0FFFF,stroke:#099
    style C6b fill:#E0FFFF,stroke:#099

    style B1 fill:#E8F4FD,stroke:#2A7
    style B2 fill:#E8F4FD,stroke:#2A7
    style B3 fill:#E8F4FD,stroke:#2A7
    style B4 fill:#E8F4FD,stroke:#2A7
    style B5 fill:#E8F4FD,stroke:#2A7
    style R1 fill:#FDEDE8,stroke:#D63
    style R2 fill:#FDEDE8,stroke:#D63
    style R3 fill:#FDEDE8,stroke:#D63
```

### Space 証明書の発行（ユースケース図）

```mermaid
flowchart TB
    Owner["👤 Space オーナー"]
    Device["🔌 デバイス"]
    Service["⚙️ SpaceService"]
    Broker["📡 Broker ノード"]

    subgraph System["Space 証明書の発行"]
        direction TB
        Create(["Space を作成<br/>ACL を定義"])
        Issue(["Space 証明書を発行<br/>ACL を埋め込み"])
        Provision(["証明書を<br/>デバイスに配布"])
        Connect(["証明書チェーンを検証<br/>ACL を強制"])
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
    G->>G: 証明書チェーンから Space A を識別
    G->>BA: Space A に従って接続をルーティング
    BA->>BA: デバイスを認証し Space ACL を読み込み
    DA->>BA: space-a/room/topic を PUBLISH
    BA->>BA: PUBLISH に Space A ACL を適用
    BA->>V: Space A 分離チャネルに公開
    V-->>BB: 同一 Space のみに配信
    BB->>BB: サブスクライバーに Space A ACL を適用
    BB-->>DB: Space A 内で MQTT PUBLISH を配信
    Note over BA,BB: メッセージは所属 Space の境界を越えない
```

各 Space は独立した信頼ドメイン、ルーティングドメイン、ポリシードメインです。その証明書階層、ACL、メッセージ名前空間は他の Space から分離されています。Space オーナーは、中央集権的な ID プロバイダーに依存せずに、独自の ID、証明書、アクセスポリシーを管理します。

## Space の設計思想

OTMC は、小規模で独立して管理される IoT 環境に焦点を当てています。

- 一般的な構成：1 つの Space あたり約 10 台のデバイス。
- 推奨上限：1 つの Space あたり 100 台のデバイス。
- 独立した所有権と PKI 管理。
- 独立した Space 単位の ACL とメッセージルーティング。
- 中央集権的なアカウントやテナント登録は不要。
- シンプルな ID とアクセス管理。
- 同じ Space は同じ Broker ノードにルーティングされ、ノード間通信が削減されます。

各 Space 証明書はカスタム X.509 拡張フィールドに Space ACL を保持します。そのため ACL は Space ID に結び付けられ、証明書チェーンとともに伝搬します。Broker は中央集権的な ACL データベースなしで各 Space のポリシーを適用できます。

Space の所有権は暗号学的に制御されます。現在の設計では、オーナーキーの復旧と所有権の移転は意図的にサポートされていません。

## 技術スタック

- **ランタイム：** Node.js
- **メッセージング：** MQTT 5
- **分散メッセージング：** Valkey / Redis Pub/Sub
- **ルーティング：** Space ベースのメッセージルーティング
- **アクセス制御：** Space 証明書のカスタム拡張フィールドに内蔵された Space ベース ACL
- **セキュリティ：** TLS / mTLS / PKI / X.509
- **ID：** Space ベースの暗号学的 ID
- **Dashboard：** Vue.js / Vite

## プロジェクトのビジョン

OTMC は、安全な IoT メッセージング基盤をオープンで利用しやすいものにすることを目指します。

すべてのデバイスとテナントを管理する中央集権的なプラットフォームに依存する代わりに、OTMC は独立した Space が共有メッセージングネットワーク内で独自の ID、ACL、信頼関係を確立できるようにし、各 Space を分離します。

**あなたの Space を作る。あなたの ID を所有する。あなたのデバイスをつなぐ。**

## プロジェクト

GitHub: https://github.com/WatorVapor/otmc.broker

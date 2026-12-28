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

## アーキテクチャ

### 静的アーキテクチャ（フローチャート）

```mermaid
flowchart LR
    Space["Space<br/>オーナー鍵 · CA · 埋め込み ACL"] -->|証明書を発行| Device["デバイス"]
    Device -->|"MQTT 5 mTLS"| Broker["Broker ノード"]
    Broker -->|"証明書チェーン検証 · ACL 強制"| Space
    Broker <-->|"Space 単位のメッセージ"| Valkey[("Valkey クラスター")]
```

### Space 証明書の発行（ユースケース図）

```mermaid
flowchart LR
    Owner(["Space オーナー"])
    Device(["デバイス"])
    Service["SpaceService"]
    Broker["Broker ノード"]

    subgraph System["Space 証明書の発行"]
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

# Stage153 – Async Secure APP_DATA Echo

MIT License © 2025 Motohiro Suzuki

## 概要
Stage153 は、QSP（Quantum-Safe Protocol）において  
**ハンドシェイク後の実データ暗号通信が成立することを実証する段階**です。

Stage152 までで確立した ProtocolCore / AlgorithmSuite を用い、
APP_DATA フレームの暗号化・復号・往復通信（secure echo）を確認します。

---

## 実行方法

### サーバー
```bash
python3 run_server153.py
クライアント
bash
コードをコピーする
python3 run_client153.py
実行結果（成功時）
Client:

text
コードをコピーする
[client] starting handshake
[client] handshake complete
[client] decrypted echo: hello stage153
Server:

text
コードをコピーする
[server] listening on 127.0.0.1:9000
[server] handshake complete
[server] connection closed
技術的ポイント
nonce 設計
text
コードをコピーする
nonce = f(epoch, seq)
暗号化・復号の双方で epoch / seq を明示的に指定

MessageFrame 内の値と完全一致させる

AEAD
AlgorithmSuite 経由

AAD = "app"

成果
フレーム定義

暗号 API 呼び出し規約

通信レベルでの完全性検証

位置づけ
Stage150: 統合ハンドシェイク完成

Stage151: 役割分離

Stage152: Algorithm Agility

Stage153: 実通信による暗号成立の証明
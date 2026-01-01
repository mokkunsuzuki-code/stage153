MIT License © 2025 Motohiro Suzuki
Stage153｜Async Secure APP_DATA Echo（epoch / seq 正式化）
目的
Stage152 までに確立した ProtocolCore + AlgorithmSuite を用い、
ハンドシェイク後の 実データ暗号通信（APP_DATA） が正しく成立することを証明する。

到達点
ハンドシェイク成功

暗号化された APP_DATA を送信

受信側で正しく復号

secure echo が成立

プロトコル仕様（確定）
フレーム
MessageFrame

frame_type = FT_APP_DATA

session_id

epoch

seq

payload (AEAD暗号文)

nonce 設計（重要）
text
コードをコピーする
nonce = f(epoch, seq)
epoch / seq を 暗号化・復号の引数として必ず明示

MessageFrame 内の epoch / seq と 完全一致 させる

AEAD
AlgorithmSuite により提供

AAD：固定値 "app"
→ フレーム意味論を暗号的に拘束

セキュリティ特性
nonce 再利用防止

リプレイ耐性（epoch / seq）

セッション境界の厳密化（session_id）

非目的（Stage153では扱わない）
rekey

epoch 更新

鍵ローテーション

複数 APP_DATA ストリーム
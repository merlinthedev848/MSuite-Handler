# CKM Handler Credential Encryption Standard (`CKM-ENC-V1`)

This specification defines how **MSuite-Handler** protects sensitive SIP/PBX credentials **at rest** in `system.db` and **in transit** when communicating with **MerlinSIP** desktop/mobile clients and any third-party development applications.

---

## 1. At-Rest Storage Encryption (`system.db`)

All sensitive credentials stored in SQLite (`extensions.sip_password`, `pbx_instances.api_secret`, `server_config.api_secret`, `server_config.smtp_pass`) are encrypted with **AES-256-GCM** before writing to disk:

- **Prefix & Format**: `enc:v1:<iv_base64>:<tag_base64>:<ciphertext_base64>`
- **Cipher**: `AES-256-GCM` (96-bit random IV per record, 128-bit authentication tag)
- **Master Key Derivation**:
  `HKDF-SHA256(ikm = DATA_ENCRYPTION_KEY || APP_SECRET_KEY, salt = "ckm-handler-salt-v1", info = "ckm-handler:at-rest:v1", length = 32)`
- **Breach Resistance**: Even if `system.db` is copied from disk, every stored password is authenticated AES-256-GCM ciphertext and cannot be decrypted without the `.env` master key (`DATA_ENCRYPTION_KEY` / `APP_SECRET_KEY`).

---

## 2. Client & Developer Transport Standard (`CKM-ENC-V1`)

When a client claims an 8-digit provisioning code (`POST /sip/provision/:code` or `POST /api/v1/provision`):

- **Request Headers (Optional Strict Mode)**:
  - `X-CKM-Encryption: CKM-ENC-V1` — instructs the handler to **omit** plaintext `sip` and return **only** `encrypted_sip`.
  - `X-CKM-App-Secret: <APP_SECRET_KEY>` — optional explicit app secret override (defaults to the server's configured `APP_SECRET_KEY`).

- **Response Envelope**:
  ```json
  {
    "ok": true,
    "success": true,
    "encryption": "CKM-ENC-V1",
    "encrypted_sip": {
      "version": "CKM-ENC-V1",
      "alg": "AES-256-GCM",
      "kdf": "SHA-256",
      "key_hint": "app_secret_pin",
      "iv": "<12-byte base64>",
      "tag": "<16-byte base64>",
      "ciphertext": "<base64 UTF-8 JSON>"
    }
  }
  ```

- **Key Derivation**:
  ```text
  key (32 bytes) = SHA-256( UTF8("CKM-ENC-V1:" + APP_SECRET_KEY + ":" + eightDigitPin) )
  ```

- **Decrypted JSON Schema**:
  ```json
  {
    "server": "pbx.chriskendall.media",
    "port": 5060,
    "domain": "pbx.chriskendall.media",
    "transport": "UDP",
    "extension": "503",
    "username": "503",
    "auth_name": "503",
    "password": "<plaintext SIP registration secret>",
    "display_name": "Extension 503",
    "data_handler_url": "https://handler.chriskendall.media"
  }
  ```

---

## 3. Reference Decryption Implementations

### C# / .NET 8+
```csharp
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes($"CKM-ENC-V1:{appSecret}:{pin}"));
byte[] iv = Convert.FromBase64String(envelope.Iv);
byte[] tag = Convert.FromBase64String(envelope.Tag);
byte[] ciphertext = Convert.FromBase64String(envelope.Ciphertext);
byte[] plaintext = new byte[ciphertext.Length];

using var aes = new AesGcm(key, 16);
aes.Decrypt(iv, ciphertext, tag, plaintext);
string json = Encoding.UTF8.GetString(plaintext);
```

### Node.js
```js
const crypto = require('crypto');

function decryptCkmEnvelope(envelope, appSecret, pin) {
  const key = crypto.createHash('sha256').update(`CKM-ENC-V1:${appSecret}:${pin}`, 'utf8').digest();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.iv, 'base64'), { authTagLength: 16 });
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  const plain = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, 'base64')), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}
```

### Python 3 (`cryptography`)
```python
import base64, hashlib, json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def decrypt_ckm_envelope(envelope: dict, app_secret: str, pin: str) -> dict:
    key = hashlib.sha256(f"CKM-ENC-V1:{app_secret}:{pin}".encode("utf-8")).digest()
    iv = base64.b64decode(envelope["iv"])
    tag = base64.b64decode(envelope["tag"])
    ct = base64.b64decode(envelope["ciphertext"])
    plain = AESGCM(key).decrypt(iv, ct + tag, None)
    return json.loads(plain.decode("utf-8"))
```

# QC JWT Sign – POC

POC การ sign JWT ด้วย **ML-DSA (FIPS 204)** และทดลอง sign + encryption ทั้ง JWE มาตรฐานและ ML-KEM บน .NET 10 Web API + PostgreSQL + Azure Key Vault emulator (Docker) โดยใช้ Scalar เป็น API document

## โครงสร้าง N-Tier และ Dependency Injection

| โปรเจกต์ | หน้าที่ | ตัวอย่าง |
|---|---|---|
| `QcJwtSign.Api` | Presentation: HTTP endpoints, authentication handlers, OpenAPI และ composition root | `Endpoints/ApiEndpoints.cs`, `Program.cs` |
| `QcJwtSign.Application` | Use cases และ interfaces สำหรับบริการและการเข้าถึงข้อมูล | `Services/TokenService.cs`, `Services/IApplicationStore.cs` |
| `QcJwtSign.Domain` | โมเดลผู้ใช้ signing key, issued token และ refresh session | `Entities.cs` |
| `QcJwtSign.Infrastructure` | PostgreSQL/EF Core, Key Vault, certificate และ encryption | `Data/ApplicationStore.cs`, `Services/SigningKeyService.cs` |

ทิศทาง project reference คือ API → Infrastructure → Application → Domain โดย API เป็น composition root และเรียก Application ผ่าน interfaces ส่วน Infrastructure implements interfaces ของ Application และ Application ไม่อ้างอิง Infrastructure หรือ EF Core โดยตรง

`Program.cs` ตั้ง `AutofacServiceProviderFactory` และลงทะเบียน encrypted token validator ของ API ส่วน [ApplicationModule](src/QcJwtSign.Infrastructure/Services/ApplicationModule.cs) ลงทะเบียนบริการอื่น ๆ:

- **Singleton:** certificate store, signing key service, token encryption service และ encrypted token validator ซึ่งใช้ cache หรือ key ร่วมกัน
- **Scoped:** token service, user authentication service และ application store โดยแต่ละ request ใช้ scope และ `AppDbContext` ของตนเอง
- บริการของ ASP.NET Core และ EF Core ลงทะเบียนผ่าน `IServiceCollection` แล้ว Autofac รวม registrations เหล่านี้เข้ากับ container

`DatabaseInitializer` ใน Infrastructure เตรียม schema และ seed ผู้ใช้ก่อนเริ่มรับ request ส่วนการหมุน refresh token ผ่าน `IApplicationStore` ใช้ transaction และ PostgreSQL `FOR UPDATE` เพื่อป้องกัน concurrent refresh

## Architecture

```
            ┌──────────────── .NET 10 Web API (host) ────────────────┐
  Client ──►│ /api/auth/token  → JsonWebTokenHandler (alg=ML-DSA-65) │
            │ /api/auth/token/jwe → JWS + RSA JWE                  │
            │ /api/auth/token/pqc → JWS + ML-KEM envelope          │
            │ /api/tokens/verify/{jwe|pqc} → decrypt + validate    │
            │ JwtBearer        → validate signed JWT เดิม            │
            │ /scalar          → API docs                            │
            └───────┬──────────────────────────────┬────────────────┘
                    │ PFX (private key)            │ metadata / public cert / users / audit
                    ▼                              ▼
     Lowkey Vault (Azure Key Vault emulator)   PostgreSQL 17
     docker :8443 (KV API) :8080 (fake MI)     docker :5433
```

| Item | Value |
|---|---|
| Root CA | ML-DSA-87, self-signed, 10 ปี (secret `qc-jwt-root-ca`) |
| JWT signing cert | ML-DSA-65, ออกโดย Root CA, 90 วัน (secret `qc-jwt-signing-*`) |
| JWT header | `alg: ML-DSA-65`, `kid` = `x5t#S256` (SHA-256 thumbprint) |
| JWKS | `/.well-known/jwks.json` ใช้ `kty: AKP` ตาม draft-ietf-cose-dilithium + `x5c` |
| ขนาด | public key 1,952 B, signature 3,309 B → token ≈ 5 KB (RS256 ≈ 0.8 KB) |

ใช้ PQC ที่มีใน .NET 10 (`MLDsa`, `CertificateRequest`) และ `Microsoft.IdentityModel` 8.19+ ซึ่งรองรับ ML-DSA ใน `X509SecurityKey` ดังนั้น `AddJwtBearer()` ตรวจ token ได้โดยไม่ต้องเขียน crypto provider เอง

## Azure Key Vault emulator ที่รันใน Docker ได้

| Emulator | Image | Secrets | Keys | Certificates | ML-DSA / PQC |
|---|---|---|---|---|---|
| **Lowkey Vault** (ใช้ในโปรเจกต์นี้) | `nagyesta/lowkey-vault` | ✅ | RSA / EC / oct | self-signed, import PFX/PEM | ❌ |
| James Gould Azure Key Vault Emulator | `jamesgoulddev/azure-keyvault-emulator` | ✅ | RSA / EC / oct | ✅ | ❌ |

> Azure Key Vault ตัวจริง (Standard/Premium/Managed HSM) ก็ยังไม่มี key type ML-DSA ให้สั่ง sign บน server

**แนวทางที่ใช้:** เก็บ PFX ของ cert ML-DSA ทั้ง private และ public เป็น **secret** แบบ `contentType = application/x-pkcs12` ซึ่งเป็นรูปแบบเดียวกับที่ Key Vault เก็บส่วน private ของ certificate จากนั้นแอปดึง PFX มาเก็บในหน่วยความจำแล้ว sign เอง วิธีนี้ใช้กับ Key Vault ตัวจริงได้ด้วย เพียงเปลี่ยน credential เป็น `DefaultAzureCredential`

เหตุผลที่เลือก Lowkey Vault:

- ไม่ต้องสร้างและติดตั้ง TLS cert เอง
- มี endpoint จำลอง Managed Identity (`:8080`)
- รองรับ persistence ผ่าน import/export

## Prerequisites

- .NET 10 SDK
- Docker Desktop
- **OS ที่รองรับ ML-DSA:** Windows 11 / Server 2025 ที่มี PQC ใน CNG (ทดสอบบน build 26200) หรือ Linux ที่ใช้ OpenSSL ≥ 3.5
- **ML-KEM:** endpoint `/api/auth/token/pqc` และ `/api/tokens/verify/pqc` ต้องใช้ OS ที่รองรับ `MLKem.IsSupported` ด้วย; endpoint JWE ใช้ RSA สำหรับ encryption

> API จึงรันบน host ไม่ได้รันใน container เพราะ image `mcr.microsoft.com/dotnet/aspnet:10.0` ยังใช้ OpenSSL 3.0 ถ้าต้องการรันใน container ให้ใช้ base image ที่มี OpenSSL 3.5+ เช่น Debian 13, Ubuntu 25.10+ หรือ Azure Linux 4

## Run

```powershell
docker compose up -d                                   # PostgreSQL :5433 + Lowkey Vault :8443/:8080
dotnet run --project src\QcJwtSign.Api --launch-profile http
```

เปิด **http://localhost:5073/scalar**

เมื่อรันครั้งแรก แอปจะทำงานดังนี้:

1. สร้างตาราง (`users`, `signing_keys`, `issued_tokens`, `refresh_sessions`, `refresh_tokens`)
2. seed ผู้ใช้ตัวอย่าง
3. สร้าง Root CA และ signing cert แล้วเก็บไว้ใน Key Vault
4. export public cert เป็น PEM ไว้ที่ [`certs/`](./certs)

| User | Password | Roles |
|---|---|---|
| `demo` | `P@ssw0rd!` | user |
| `admin` | `Adm1n@ssw0rd!` | user, admin |

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/register` | – | สมัครผู้ใช้ |
| POST | `/api/auth/token` | – | login เพื่อรับ JWT ที่ sign ด้วย ML-DSA-65 และ refresh token |
| POST | `/api/auth/token/jwe` | – | login เพื่อรับ JWT ที่ sign แล้วเข้ารหัสเป็น JWE สำหรับปลายทางภายใน POC |
| POST | `/api/auth/token/pqc` | – | login เพื่อรับ JWT ที่ sign แล้วเข้ารหัสด้วย ML-KEM ใน envelope เฉพาะ POC |
| POST | `/api/auth/refresh` | refresh token ใน body | หมุน refresh token และออก access token ใหม่ในรูปแบบเดิม |
| GET | `/api/auth/me` | Bearer | endpoint ที่ป้องกันไว้ ใช้ทดสอบการ validate token |
| GET | `/api/auth/me/encrypted` | Bearer | รับ JWE หรือ ML-KEM POC envelope แล้วถอดและ validate ก่อนส่ง claims |
| POST | `/api/tokens/verify` | – | ตรวจ token และ decode header/payload |
| POST | `/api/tokens/verify/jwe` | – | ถอด JWE ด้วย key ของ POC แล้วตรวจ signature และ claims |
| POST | `/api/tokens/verify/pqc` | – | ถอด ML-KEM envelope ของ POC แล้วตรวจ signature และ claims |
| GET | `/api/tokens/issued` | Bearer | audit log ของ token ที่ออก (PostgreSQL) |
| GET | `/api/certificates` | – | รายการ signing cert |
| POST | `/api/certificates/rotate` | admin | ออก signing cert ใหม่ โดย cert เดิมยังใช้ verify ได้จนหมดอายุ |
| GET | `/api/certificates/root-ca.pem` | – | ดาวน์โหลด Root CA |
| GET | `/api/certificates/{kid}.pem` | – | ดาวน์โหลด signing cert |
| GET | `/.well-known/jwks.json` | – | JWKS (`kty: AKP`) |

### ตัวอย่างการใช้งาน (PowerShell)

```powershell
$t = Invoke-RestMethod http://localhost:5073/api/auth/token -Method Post -ContentType 'application/json' `
     -Body '{"username":"demo","password":"P@ssw0rd!"}'
Invoke-RestMethod http://localhost:5073/api/auth/me -Headers @{ Authorization = "Bearer $($t.accessToken)" }
```

### Sign + encryption

JWT แบบ sign อย่างเดียว (JWS) ไม่ซ่อน payload ส่วน JWT ที่เข้ารหัสได้ใช้ JWE และสามารถซ้อน JWS ไว้ภายในได้ ทั้งสอง endpoint ใหม่ sign ด้วย cert ML-DSA เดิม **ก่อน** เข้ารหัสด้วย public key ของผู้รับ:

| Endpoint | รูปแบบ | Encryption | การรองรับปลายทาง |
|---|---|---|---|
| `/api/auth/token/jwe` | Nested JWS ใน compact JWE | RSA-OAEP (RSA 3072) + A256CBC-HS512 | เป็น JWE มาตรฐาน แต่ RSA ไม่ใช่ post-quantum; ปลายทางต้องมี private key และรองรับ JWE, ML-DSA รวมถึงตรวจ issuer/audience/expiry |
| `/api/auth/token/pqc` | `qc-pqc-v1` envelope เฉพาะ POC **ไม่ใช่ JWE** | ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM | ปลายทางต้อง implement รูปแบบนี้และตรวจ ML-DSA ด้วย จึงใช้ JWT middleware ทั่วไปโดยตรงไม่ได้ |

cert ML-DSA มีไว้ sign/verify ไม่ใช่ encryption key; POC สร้าง RSA และ ML-KEM key แยกสำหรับจำลองปลายทางในแอปเดียวกัน เก็บ private key เป็น PKCS#8 secret ใน Key Vault emulator (`qc-jwt-recipient-rsa`, `qc-jwt-recipient-mlkem768`) และโหลดใน memory เมื่อใช้งานครั้งแรก จึงใช้ทดสอบข้ามการ restart ได้ ค่า `alg` และ `kid` ใน response เป็นของ **signature** ส่วน `tokenLength` เป็นขนาด ciphertext ที่ส่งจริง

#### ทดลอง JWE ด้วย PowerShell

```powershell
$t = Invoke-RestMethod http://localhost:5073/api/auth/token/jwe -Method Post -ContentType 'application/json' `
     -Body '{"username":"demo","password":"P@ssw0rd!"}'
Invoke-RestMethod http://localhost:5073/api/tokens/verify/jwe -Method Post -ContentType 'application/json' `
     -Body (@{ token = $t.accessToken } | ConvertTo-Json -Compress)
```

#### ทดลอง ML-KEM ด้วย PowerShell

```powershell
$t = Invoke-RestMethod http://localhost:5073/api/auth/token/pqc -Method Post -ContentType 'application/json' `
     -Body '{"username":"demo","password":"P@ssw0rd!"}'
Invoke-RestMethod http://localhost:5073/api/tokens/verify/pqc -Method Post -ContentType 'application/json' `
     -Body (@{ token = $t.accessToken } | ConvertTo-Json -Compress)
```

ผลออก token มี `accessToken`, `tokenType` (`JWE` หรือ `PQC-Envelope`), `expiresIn` เป็นวินาที, `alg`, `kid`, `tokenLength`, `signatureLength` เป็น bytes, `refreshToken` และ `refreshExpiresAt` ผล verify ตอบ HTTP 200 พร้อม `isValid: true` และ `claims` เมื่อถอดรหัสและตรวจ signature, issuer, audience และอายุ token ผ่านแล้ว มิฉะนั้นตอบ `isValid: false`, `error: "Invalid encrypted token."` และ `claims: null`; รหัสผ่านผิดตอบ HTTP 401 ตอนออก token

นำ encrypted token ทั้งสองแบบไปเรียก endpoint ที่ป้องกันไว้ได้:

```powershell
Invoke-RestMethod http://localhost:5073/api/auth/me/encrypted `
     -Headers @{ Authorization = "Bearer $($t.accessToken)" }
```

endpoint นี้ถอดรหัสด้วย key ของ POC แล้วตรวจ ML-DSA signature, issuer, audience และอายุ token ก่อนคืน name/claims; token ที่ไม่มี, ผิดรูปแบบ, ถูกแก้ไข หรือหมดอายุตอบ HTTP 401 เช่นเดียวกับ signed-only token ซึ่งใช้ได้กับ `/api/auth/me` เดิมเท่านั้น ใน Scalar ให้นำ `accessToken` ไปใส่ช่อง Bearer โดยไม่ต้องใส่คำว่า `Bearer` ซ้ำ

ดูตัวอย่าง request ทั้งหมดใน [`QcJwtSign.Api.http`](./src/QcJwtSign.Api/QcJwtSign.Api.http) และสไลด์ [JWT Signing & Encryption](./docs/QC-token-sign-presentation.html)

รัน smoke test หลังเปิด API (มีการออก token และบันทึก audit log):

```powershell
.\tests\encryption-smoke.ps1
```

การทดสอบครอบคลุม round-trip ทั้งสองแบบ, แก้ไขแต่ละ segment, malformed input และ signed bearer เดิม; การตรวจ inner signature ที่ถูกแก้ไขและการใช้ key ที่บันทึกไว้จาก API อีก instance ได้ทดสอบแยกแล้ว

สำหรับการเชื่อมระบบจริง ต้องใช้ public encryption key ของปลายทางที่เชื่อถือได้แทน key ภายใน POC และปลายทางเก็บ private key ของตนเอง โค้ดนี้ยังไม่มีการแลกเปลี่ยน key, key rotation หรือการเลือก recipient; endpoint `/api/auth/me` ยังคงรับเฉพาะ signed JWT เดิม ไม่ได้ตั้งค่าให้รับ JWE หรือ envelope ใหม่ และไม่ควรส่ง token เข้า log

### Refresh token

Login ทั้งสามแบบคืน `refreshToken` แบบสุ่มแยกจาก access token ส่งไปที่ endpoint เดียวกันได้โดยไม่ต้องส่ง access token; ระบบจะออก access token รูปแบบเดิมพร้อม refresh token ใหม่:

#### ทดลองผ่าน Scalar

1. เรียก `POST /api/auth/token`, `/api/auth/token/jwe` หรือ `/api/auth/token/pqc` ด้วย username/password
2. ใน response คัดลอกค่า **`refreshToken`** ไม่ใช่ `accessToken`
3. เรียก `POST /api/auth/refresh` โดยใส่ค่าใน **JSON request body** ไม่ต้องใส่ในช่อง Bearer:

   ```json
   {
     "refreshToken": "<refreshToken จาก response>"
   }
   ```

4. Response จะมี `accessToken` และ `refreshToken` **ชุดใหม่** เก็บ refresh token ใหม่ไว้ใช้ครั้งถัดไป ส่วน access token ใหม่ให้นำไปใส่ Bearer เพื่อเรียก `/api/auth/me` สำหรับ sign-only หรือ `/api/auth/me/encrypted` สำหรับ JWE และ ML-KEM

การนำ encrypted `accessToken` หรือ token จากช่อง Bearer มาใส่เป็น `refreshToken` จะได้ **401** เพราะเป็นคนละ credential หากส่ง refresh token ที่ใช้ไปแล้วซ้ำ ระบบจะยกเลิก refresh session นั้นและต้อง login ใหม่ ส่วน request ที่ไม่มี body หรือ JSON ไม่ถูกต้องอาจได้ **400**

#### ทดลองด้วย PowerShell

```powershell
$login = Invoke-RestMethod http://localhost:5073/api/auth/token/jwe -Method Post -ContentType 'application/json' `
    -Body '{"username":"demo","password":"P@ssw0rd!"}'
$next = Invoke-RestMethod http://localhost:5073/api/auth/refresh -Method Post -ContentType 'application/json' `
    -Body (@{ refreshToken = $login.refreshToken } | ConvertTo-Json -Compress)
# เก็บ $next.refreshToken แทนค่าเดิมสำหรับการ refresh ครั้งถัดไป
```

- Refresh token ใช้ได้ **ครั้งเดียว**; หากนำ token เก่ามาใช้ซ้ำ ระบบตอบ 401 และยกเลิก refresh session นั้นทั้งหมด รวมถึง refresh token ล่าสุดที่ออกไปแล้ว
- Session มีอายุสูงสุด 7 วันนับจาก login ครั้งแรก (`refreshExpiresAt`); การ refresh ไม่ต่ออายุ session และ token ที่หมดอายุ/ถูกยกเลิกตอบ 401
- การยกเลิก refresh session **ไม่ยกเลิก access token ที่ออกไปแล้ว** ซึ่งยังใช้ได้จนหมดอายุ
- ฐานข้อมูลเก็บ SHA-256 hash ของ refresh token เท่านั้น พร้อมสถานะ session; startup เพิ่มตาราง `refresh_sessions` และ `refresh_tokens` สำหรับฐานข้อมูล POC เดิมแบบไม่ลบข้อมูล
- Refresh token เป็น credential: ใช้ HTTPS นอกเครื่อง local, เก็บอย่างปลอดภัย และห้าม log หรือ commit; POC นี้ยังไม่มี endpoint logout/revoke แบบผู้ใช้สั่งเองหรือ cleanup token ที่หมดอายุ
- หลีกเลี่ยง concurrent refresh/retry ด้วย token เดียวกัน เพราะจะถูกมองเป็น replay และยกเลิก session; หาก session ถูกยกเลิกให้ login ใหม่

ทดสอบการหมุน token, replay และ concurrent refresh ด้วย `.\tests\refresh-smoke.ps1` หลังรัน API

รายละเอียด wire format ML-KEM POC (ทุก segment หลัง version เป็น base64url ไม่มี padding):

```
qc-pqc-v1.<encapsulation>.<nonce>.<ciphertext>.<tag>
```

`encapsulation` คือ ML-KEM-768 ciphertext; ใช้ shared secret กับ HKDF-SHA-256 (salt = encapsulation, info = UTF-8 `qc-jwt-sign/poc/mlkem768-a256gcm/v1`, output 32 bytes) สร้าง AES key; AES-256-GCM ใช้ nonce 12 bytes, tag 16 bytes และ AAD เป็น UTF-8 info เดียวกัน plaintext คือ compact JWS ซึ่งต้อง validate หลัง decrypt

## Configuration (`appsettings.json`)

- `PqcJwt:SigningAlgorithm` – `ML-DSA-44` | `ML-DSA-65` | `ML-DSA-87`
- `PqcJwt:RootCaAlgorithm`, `SigningCertValidityDays`, `TokenLifetimeMinutes`, `RefreshTokenLifetimeDays`, `Issuer`, `Audience`
- `KeyVault:VaultUri`, `KeyVault:TokenEndpoint`, `KeyVault:TrustEmulatorCertificate`

## เปลี่ยนไปใช้ Azure Key Vault ตัวจริง

1. ติดตั้ง package ใน Infrastructure: `dotnet add src/QcJwtSign.Infrastructure/QcJwtSign.Infrastructure.csproj package Azure.Identity`
2. ใน [ApplicationModule.cs](src/QcJwtSign.Infrastructure/Services/ApplicationModule.cs) เปลี่ยน credential ที่ใช้สร้าง `SecretClient` เป็น `new DefaultAzureCredential()` และตั้ง `KeyVault:VaultUri` เป็น URI ของ vault จริง
3. ตั้ง `KeyVault:TrustEmulatorCertificate` เป็น `false` และนำการตั้ง `DisableChallengeResourceVerification` ออก โดยไม่ต้องใช้ token endpoint จำลอง
4. กำหนดสิทธิ์ data plane ตามหน้าที่ของแอป เช่น `Key Vault Secrets Officer` เมื่อต้องสร้างหรือหมุน key หรือ `Key Vault Secrets User` สำหรับอ่านอย่างเดียว

## Reset

```powershell
docker compose down -v; Remove-Item certs -Recurse
```

## ข้อจำกัดของ POC

- private key ถูกโหลดเข้าหน่วยความจำของแอป เพราะยังไม่มี HSM หรือ Key Vault ที่รองรับ remote ML-DSA sign
- JOSE algorithm `ML-DSA-*` ยังเป็น IETF draft และ API `MLDsa` ใน .NET 10 ยังเป็น `[Experimental]` (SYSLIB5006)
- ใช้ `EnsureCreated()` แทน EF migrations
- token ใหญ่ประมาณ 5 KB จึงควรตรวจขนาด header limit ของ reverse proxy หรือ gateway (เช่น nginx default 8 KB)
- encrypted token ใหญ่ขึ้นอีก (ML-KEM envelope ตัวอย่างมากกว่า 8 KB) ควรตรวจข้อจำกัดของ HTTP body/header ก่อนใช้งาน
- key ของปลายทาง POC สร้างแบบ lazy สำหรับ single instance เท่านั้น ไม่มี distributed locking/rotation และ format ML-KEM เป็นการทดลอง ไม่ใช่มาตรฐานหรือ production-ready

# Security Audit Agent

**Purpose**: Identify every usage of cryptographic primitives and verify that they follow modern security best practices.

**Scope**:
- Encryption utilities (`Encrypter`, `Decrypter`).
- Password handling (`PasswordHasher`, `UserPasswordEncryptionHandler`).
- JAAS login modules located under `src/main/java/com/enterprisepasswordsafe/jaas`.

**Instructions**:
```
1. Search the codebase for imports of `javax.crypto.*`, `org.bouncycastle.*`, or any other crypto libraries.
2. For each discovered class, list:
   - The algorithm name (e.g., AES, RSA, DES).
   - Cipher mode (e.g., CBC, GCM) and padding scheme.
   - Key sizes and whether keys are generated or hard‑coded.
3. Flag any usage of weak algorithms (DES, 3DES, MD5, SHA‑1) or unsafe modes (ECB, no IV).
4. Produce a Markdown report summarising findings and providing remediation recommendations (e.g., replace DES with AES‑256 GCM, move hard‑coded keys to a secure vault).
```

**Usage Example**:
```java
load(source: "EnterprisePasswordSafe/agents/SecurityAuditAgent")
delegate(source: "EnterprisePasswordSafe/agents/SecurityAuditAgent", instructions: "")
```

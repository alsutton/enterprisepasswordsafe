# Security Audit Agent

**Purpose**: Map every usage of cryptographic primitives and authentication
logic, and verify it follows current best practice for this codebase (which is
actively modernising away from weak algorithms).

**Scope**:
- Encryption utilities: `database/Encrypter.java`, `database/Decrypter.java`,
  `engine/utils/KeyUtils.java`.
- Password/access-key handling: `engine/users/UserPasswordEncryptionHandler.java`
  (PBE key derivation), `engine/users/UserAccessKeyEncryptionHandler.java`,
  `database/User.java`, `database/Group.java`, `database/Membership.java`,
  `database/UserAccessControl.java`.
- Access-control chain: `engine/accesscontrol/AccessControl.java`,
  `engine/accesscontrol/AccessControlBuilder.java`.
- JAAS login modules: `engine/jaas/` (LDAP/AD and database authentication).
- Web authentication boundary: `ui/web/servletfilter/AuthenticationFilter.java`,
  `ui/web/servlets/{Login,LoginAuthenticationServlet,VerifyLogin}.java`, and
  the self-authenticating raw API at `ui/web/rawapi/`.

**Instructions**:

```
1. Search for imports of `javax.crypto.*`, `java.security.*` and
   `org.bouncycastle.*` under src/main/java.
2. For each class found, list: the algorithm (e.g. AES, RSA), the mode of
   operation and padding (e.g. CBC/GCM, PKCS5/1), key sizes, and whether keys
   are generated, derived from a password, wrapped, or hard-coded.
3. Flag weak algorithms (DES, 3DES, MD5, SHA-1), unsafe modes (ECB, missing
   IV/nonce) and short keys. Compare against the project's stated direction:
   never propose a cipher weaker than what the code already uses.
4. Check the audit log (`database/TamperproofEventLogDAO.java`) for ordering/
   sealing semantics and report anything that writes events outside it.
5. Produce a Markdown report summarising findings and remediation suggestions,
   explicitly noting anything found outside the scope lists above.
```

**Usage Example**:
```java
load(source: "EnterprisePasswordSafe/agents/SecurityAuditAgent")
delegate(source: "EnterprisePasswordSafe/agents/SecurityAuditAgent", instructions: "")
```

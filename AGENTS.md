# AGENTS.md – Project Knowledge Agents

This repository ships with a set of **knowledge agents** (plain‑text specifications) that describe common analysis tasks for the Enterprise Password Safe codebase.  The agents are written in the format expected by the Goose AI framework and can be loaded with the `load` tool (e.g. `load(source: "EnterprisePasswordSafe/agents/DatabaseMigrationAgent")`).  They help future contributors quickly spin up sub‑agents for:

* **Database schema migration & versioning** – walks the `src/main/java/com/enterprisepasswordsafe/database/schema` package, extracts table definitions, and generates migration scripts.
* **Security audit** – inspects all classes dealing with encryption, authentication, and permission handling.
* **Web UI component inventory** – enumerates JSP tags, servlets, and static resources under `src/main/java/com/enterprisepasswordsafe/ui/web`.
* **Legacy migration check‑list** – verifies that all TODO markers related to the old migration process have been resolved.
* **Dependency graph extraction** – builds a call‑graph for critical entry points such as `PasswordProcessor`, `AccessControlBuilder`, and JAAS login modules.

Each agent lives in its own sub‑directory under `agents/` and contains a short description, required inputs, and a skeleton instruction block that can be fed to the `delegate` tool.

---

## Directory layout

```
AGENTS.md                – This overview file (you are reading it)
agents/
├─ DatabaseMigrationAgent/
│   └─ README.md         – Agent description and usage
├─ SecurityAuditAgent/
│   └─ README.md
├─ WebUIInventoryAgent/
│   └─ README.md
├─ LegacyMigrationCheckAgent/
│   └─ README.md
└─ DependencyGraphAgent/
    └─ README.md
```

The individual `README.md` files contain the concrete agent instructions (see the templates below).  New agents can be added following the same pattern.

---

## How to use an agent

1. **Load the agent** – `load(source: "EnterprisePasswordSafe/agents/DatabaseMigrationAgent")`
2. **Run the agent** – invoke `delegate` with the loaded instructions, optionally overriding parameters.
3. **Inspect the result** – the agent returns a concise report (Markdown, JSON, or plain‑text) that can be stored in the repository or used for further automation.

---

## Agent templates (excerpt)

Below is a shortened version of each agent’s README.  The full files are stored in the repository under `agents/…`.

### DatabaseMigrationAgent/README.md
```markdown
# Database Migration Agent

**Purpose**: Generate a complete migration plan from the current schema version to the latest version.

**Inputs**:
- Target schema version (optional, defaults to latest).
- Path to the source code (default: `src/main/java/com/enterprisepasswordsafe/database/schema`).

**Instructions** (to be passed to `delegate`):
```
1. Parse all `*Table.java` files in the schema package.
2. Extract column definitions, primary/foreign keys, and indexes.
3. Compare against `SchemaVersion` enum to determine missing migrations.
4. Produce an ordered list of SQL statements (DDL) that will upgrade the database.
5. Output a Markdown summary and a `migration.sql` file.
```
``` 
---

### SecurityAuditAgent/README.md
```markdown
# Security Audit Agent

**Purpose**: Identify all locations where cryptographic primitives are used and verify that best‑practice configurations are applied.

**Scope**:
- Encryption utilities (`Encrypter`, `Decrypter`).
- Password handling (`PasswordHasher`, `UserPasswordEncryptionHandler`).
- JAAS login modules.

**Instructions**:
1. Search for classes that import `javax.crypto` or `org.bouncycastle`.
2. List each occurrence of key generation, cipher mode, and padding.
3. Flag any hard‑coded keys or weak algorithms (e.g., DES, MD5).
4. Produce a report summarising findings and remediation suggestions.
```
---

### WebUIInventoryAgent/README.md
```markdown
# Web UI Inventory Agent

**Purpose**: Create an inventory of all JSP pages, tag files, and servlet classes.

**Instructions**:
1. Walk `src/main/java/com/enterprisepasswordsafe/ui/web`.
2. Record each `.jsp`, `.tag`, and `*Servlet.java` file with its package.
3. Generate a table of URLs (derived from servlet mappings in `web.xml`).
4. Export as `WEB_UI_INVENTORY.md`.
```
---

### LegacyMigrationCheckAgent/README.md
```markdown
# Legacy Migration Check‑list Agent

**Purpose**: Ensure that all legacy migration TODOs have been addressed.

**Instructions**:
1. Search the codebase for `TODO` comments containing the word `migration`.
2. For each match, output the file path, line number, and comment text.
3. Summarise the count of remaining migration tasks.
```
---

### DependencyGraphAgent/README.md
```markdown
# Dependency Graph Agent

**Purpose**: Produce a focused call‑graph for critical entry points.

**Inputs**:
- Symbol name (e.g., `PasswordProcessor`).
- Depth (default 2).

**Instructions**:
1. Use the `analyze` tool with `focus` on the provided symbol.
2. Export the graph in Mermaid syntax.
3. Save as `<symbol>_graph.md`.
```
---

Feel free to extend or adapt these agents for your own workflows.

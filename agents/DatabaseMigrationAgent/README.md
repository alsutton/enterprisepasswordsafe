# Database Migration Agent

**Purpose**: Summarise how the schema is laid out and what upgrade steps would
be needed to move between schema versions.

**Inputs**:
- Target schema version (optional, defaults to `SchemaVersion.CURRENT_SCHEMA`).
- Path to the table definitions (default: `src/main/java/com/enterprisepasswordsafe/database/schema`).

**Instructions** (to be passed to `delegate`):

```
1. Locate all `*Table.java` files in the schema package (they extend
   `AbstractTable`). Read `SchemaVersion.java` in the same package:
   `CURRENT_SCHEMA` is the version new databases are created at, and
   `update()` normalises legacy date-based version numbers (>= 10,000,000)
   to `LEGACY_SCHEMA` (0) so every upgrade step runs.
2. For each table, extract from `getAllColumns()` / `getAllIndexes()` the
   column list, types, nullability, primary keys and indexes, and from
   `updateSchema(long schemaID)` the conditional upgrade blocks
   (`if (schemaID < SchemaVersion.SCHEMA_YYYYMM) { ... }`).
3. Note tables/columns that are only created in `create()` or only inside
   `updateSchema` guards — these are the drift a migration plan must cover.
4. Produce a Markdown summary: one section per table, then an ordered list of
   upgrade steps for the delta from the requested starting version to the
   target. State assumptions explicitly; do not invent SQL that the code
   doesn't implement.
```

**Usage Example**:
```java
load(source: "EnterprisePasswordSafe/agents/DatabaseMigrationAgent")
delegate(source: "EnterprisePasswordSafe/agents/DatabaseMigrationAgent", instructions: "")
```

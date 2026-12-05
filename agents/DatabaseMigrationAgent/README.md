# Database Migration Agent

**Purpose**: Generate a complete migration plan from the current schema version to the latest version.

**Inputs**:
- `target_schema_version` (optional, defaults to the latest version defined in the code).
- `schema_path` (optional, defaults to `src/main/java/com/enterprisepasswordsafe/database/schema`).

**Instructions** (to be passed to `delegate`):
```
1. Locate all `*Table.java` files under the `schema_path`.
2. For each table file, extract column definitions, primary keys, foreign keys, and indexes using the `ColumnSpecification`, `IndexSpecification`, and related classes.
3. Read the `SchemaVersion` enum to determine the current version and any newer versions.
4. Compute the difference between the current database schema and the target version.
5. Generate an ordered list of SQL DDL statements required to upgrade the database, respecting dependencies (e.g., create referenced tables first).
6. Produce a Markdown summary describing each migration step and write the SQL statements to a file named `migration.sql` at the repository root.
```

**Usage Example**:
```java
// Load the agent
load(source: "EnterprisePasswordSafe/agents/DatabaseMigrationAgent")
// Run with default parameters
delegate(source: "EnterprisePasswordSafe/agents/DatabaseMigrationAgent", instructions: "")
```

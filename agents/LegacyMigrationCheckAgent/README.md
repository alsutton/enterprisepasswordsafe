# Legacy Migration Check‑list Agent

**Purpose**: Ensure that all migration‑related TODO comments left from past development efforts have been resolved.

**Instructions**:
```
1. Search the entire codebase for comments matching the pattern `TODO.*migration` (case‑insensitive).
2. For every match, output:
   - File path
   - Line number
   - Full comment text
3. Summarise the total number of outstanding migration TODOs.
4. Write the detailed list and summary to `LEGACY_MIGRATION_TODO.md` at the repository root.
```

**Usage Example**:
```java
load(source: "EnterprisePasswordSafe/agents/LegacyMigrationCheckAgent")
delegate(source: "EnterprisePasswordSafe/agents/LegacyMigrationCheckAgent", instructions: "")
```

# Legacy Migration Check-list Agent

**Purpose**: Ensure that migration-related TODO comments left over from past development efforts are known and tracked.

**Instructions**:

```
1. Search the codebase for comments matching `TODO` (case-sensitive) that also
   mention `migration` (case-insensitive):
   `grep -rni 'TODO' --include='*.java' src | grep -i migration`
   (there have historically been none; an empty result is a valid answer).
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

# Database layer — AGENTS.md

Scope: `com.enterprisepasswordsafe.database` (DAOs, entities, schema
definitions, DAL vendor strategy, connection pool).

## How persistence is wired

- **Runtime config comes from the database, seeded from env vars.**
  `Repositories` (in `engine/`) holds singleton `Supplier`s for
  `JDBCConnectionInformation` and the `DatabasePoolFactory`. In production those
  are `EnvironmentVariableBackedJDBCConfigurationRepository` / defaults; tests
  swap them (see `src/test/.../TestJDBCConfiguration`).
- **Connection pooling**: `dbpool/DatabasePoolFactory` → `DatabasePool`, a
  commons-dbcp2 pool named `pwsafe`, reached via the commons-dbcp2
  `DriverManager` service (`jdbc:apache:commons:dbcp:pwsafe`). `DatabasePool`
  creates the pool from the JDBC configuration stored in the `Configuration`
  table. `DatabaseAccessManager` re-initialises the pool (e.g. after JDBC
  settings change) and triggers `new SchemaVersion().update()`.
- **Schema auto-migration**: every pool creation calls `SchemaVersion.update()`
  (see `dbpool/DatabasePool.java`), which applies per-table
  `updateSchema(normalizedSchema)` and writes `CURRENT_SCHEMA` back to
  `ConfigurationOption.SCHEMA_VERSION`. Legacy date-based versions
  (≥ 10,000,000) are normalised to `LEGACY_SCHEMA` so all steps run.

## DAO conventions

- DAOs are singletons: `XxxDAO.getInstance()` (e.g. `UserDAO.getInstance()`).
- DAOs open/close connections themselves (via `getConnection()`), following the
  pattern in `UserDAO`/`PasswordDAO`; check an existing DAO before adding one
  and copy the structure (constructor private, `instance` field, JDBC in
  try-with-resources / finally).
- Entities double as crypto handles: `User.decryptAccessKey(password)`,
  `Group.getAccessKey(...)`, etc. Decryption usually happens immediately after
  authentication, not lazily in the servlet.
- "Actions" (`actions/`) capture higher-level workflows (e.g. password search /
  expiry); `actions/password/*` for password-specific queries used by both UI
  and reports.
- `derived/` holds read-only result types built with Immutables
  (`@Value.Immutable` etc.); the `Immutable*` classes are generated at build
  time — see the root `AGENTS.md`.

## Writing or changing schema

Table classes live in `schema/XxxTable.java` and extend `AbstractTable`.
Conventions to keep:

- `getAllColumns()` / `getAllIndexes()` describe the **current** layout;
  `create()` builds a fresh database.
- `updateSchema(long schemaID)` is a **final template method** on
  `AbstractTable`: it returns early when `schemaID >=
  SchemaVersion.CURRENT_SCHEMA`, then calls the abstract
  `applyUpgrades(schemaID)`. Implement `applyUpgrades` (not `updateSchema`)
  in each table, with incremental steps guarded by
  `if (schemaID < SchemaVersion.SCHEMA_YYYYMM) { ... }` blocks — do not add
  your own `CURRENT_SCHEMA` early-return.
- Tables are singletons like the DAOs: a private constructor plus a
  `private static final class InstanceHolder { static final XxxTable
  INSTANCE = ...; }`, exposed through `getInstance()`. Don't allocate new
  instances.
- `SchemaVersion.TABLES` is the single registry of every table, iterated by
  both `create()` and `update()` (and the schema tests). A new table must be
  added there, never to hand-written per-operation lists.
- Primary keys/constraints are expressed through `TableSpecification` /
  `ColumnSpecification` / `IndexSpecification`, which the DAL renders as DDL —
  prefer extending those over emitting raw SQL.
- Table name comes from `getTableName()`; many tables embed it in the class
  javadoc — keep it in sync.
- Adding a new table: create the `*Table.java` (singleton, implementing
  `applyUpgrades`), register it in the `SchemaVersion.TABLES` registry, and
  add matching upgrade handling if it predates the current schema.
- Bumping `CURRENT_SCHEMA`: add a `SCHEMA_YYYYMM` constant, set it as
  `CURRENT_SCHEMA`, make every table's `applyUpgrades` handle the delta, and add
  an upgrade test modelled on
  `src/test/java/com/enterprisepasswordsafe/database/schema/PasswordsTableUpgradeTest.java`
  registered in `tests.bzl`.

## Vendor-specific SQL (DAL)

`vendorspecific/` holds the abstraction that renders EPS-flavoured DDL/queries
per database:

- `DALInterface` — contract; `AbstractDAL` — shared implementation.
- `implementations/*DAL.java` — per-vendor (Derby, HSQLDB, DB2, MySQL, Oracle,
  PostgreSQL, SQL Server). `GenericDAL` is the fallback for unknown types.
- `SupportedDatabase` (enum) maps the `EPS_DATABASE_TYPE` string (matched
  case-insensitively) to the DAL class; `DALFactory.getDAL(type)` does the
  lookup and falls back to `GenericDAL`.
- `BOMFactory` obtains the current DAL; tables and DAOs call it rather than
  writing SQL directly.

When fixing a rendering bug, check whether it belongs in `AbstractDAL` (all
databases) or a specific `*DAL` (one dialect). If you add a new vendor, add it
to `SupportedDatabase` too — the enum is the registry.

## Testing

- DAO/schema tests call `TestJDBCConfiguration.forceTestingConfiguration()`
  (usually via `EmbeddedDatabaseTestBase`) to boot an embedded Derby with a
  fresh schema. They are JUnit 5 but registered individually in `tests.bzl`
  (`_UNIT_TESTS`) — see the root `AGENTS.md`.
- `PasswordDAOTests` is the canonical example of an embedded-database test;
  `SchemaVersionTest` / `PasswordsTableUpgradeTest` cover upgrade behaviour.

## Security notes

`Decrypter`/`Encrypter` are crypto boundaries (RSA key transport for password
access keys, AES for data). `TamperproofEventLogDAO` enforces a sealed,
ordered audit log — never bypass it by writing events directly. Access rules
are enforced at the DAO/access-control layer, not only in the UI.

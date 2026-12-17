# Web UI Inventory Agent

**Purpose**: Produce an inventory of the web UI: JSP pages, static resources,
servlet mappings and the filters that guard them.

**Instructions**:

```
1. Walk `src/main/webapp` (the JSPs, static resources and `WEB-INF/` config
   live there — NOT `src/main/java/.../ui/web`, which is Java code).
2. Record each `.jsp` file with its path relative to `src/main/webapp` and
   whether it is a standalone root page (e.g. login.jsp, passwordsync.jsp) or
   is wrapped by a SiteMesh decorator (see `WEB-INF/decorators.xml`).
3. Parse `src/main/webapp/WEB-INF/web.xml`:
   - `<servlet>` + `<servlet-mapping>` pairs (there are no @WebServlet
     annotations except on InitialiseDatabaseServlet),
   - `<filter>` + `<filter-mapping>` pairs, noting which paths are gated by
     AuthenticationFilter/AdminFilter/SubadminFilter and that /api/* is not.
4. Generate a Markdown table with columns: **JSP Path**, **Backing servlet(s)
   / URL pattern(s)**, **Decorator**, **Guarded by**.
5. Save the table to `WEB_UI_INVENTORY.md` at the repository root.
```

**Usage Example**:
```java
load(source: "EnterprisePasswordSafe/agents/WebUIInventoryAgent")
delegate(source: "EnterprisePasswordSafe/agents/WebUIInventoryAgent", instructions: "")
```

# Web UI Inventory Agent

**Purpose**: Produce a complete inventory of all JSP pages, tag files, and servlet classes used by the web UI.

**Instructions**:
```
1. Walk the directory `src/main/java/com/enterprisepasswordsafe/ui/web`.
2. Record each file with one of the following extensions:
   - `.jsp`
   - `.tag`
   - `*Servlet.java`
3. For each servlet, read its `@WebServlet` annotation (or `web.xml` mappings) to derive the URL pattern.
4. Generate a Markdown table with columns: **File Path**, **Package**, **Type**, **URL** (if applicable).
5. Save the table to `WEB_UI_INVENTORY.md` at the repository root.
```

**Usage Example**:
```java
load(source: "EnterprisePasswordSafe/agents/WebUIInventoryAgent")
delegate(source: "EnterprisePasswordSafe/agents/WebUIInventoryAgent", instructions: "")
```

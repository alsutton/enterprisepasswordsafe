# Dependency Graph Agent

**Purpose**: Produce a focused call-graph for critical entry points in the application.

**Inputs**:
- `symbol_name` — the class or method name to analyse (case-sensitive; e.g. `PasswordProcessor`, `AccessControlBuilder`).
- `depth` — maximum call-graph depth (default 2).

**Instructions**:

```
1. Invoke the `analyze` tool with `focus` set to `symbol_name` and
   `follow_depth` set to `depth`. Point it at a file or directory (start at
   `src/main/java`); focus scans are case-sensitive.
2. Export the resulting call graph in Mermaid syntax.
3. Save the Mermaid diagram to a file named `<symbol_name>_graph.md` in the repository root.
4. Optionally, include a brief textual summary of the most important outgoing calls.
```

**Usage Example**:
```java
load(source: "EnterprisePasswordSafe/agents/DependencyGraphAgent")
delegate(source: "EnterprisePasswordSafe/agents/DependencyGraphAgent", instructions: "symbol_name=AccessControlBuilder depth=3")
```

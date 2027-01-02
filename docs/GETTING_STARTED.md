<!--
Copyright (c) 2001-2027 Al Sutton

Permission to use, copy, modify, and distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
-->

# Getting started with Enterprise Password Safe

This guide takes you from a fresh checkout of the repository to a locally
running Enterprise Password Safe (EPS) instance. It covers the standalone
development server, the deployable WAR, and Docker, and explains when an
external database should be used instead of the local demo database.

> **Pre-release software:** EPS is currently pre-release and is undergoing
> modernisation. Use these instructions for evaluation and development, and
> review the security and operational requirements before deploying it for
> production use.

Related documentation:

- [README](../README.md) — build, configuration, and deployment overview
- [Administrator and user manual](manual.htm) — application and security guidance
- [Spring web configuration](spring-web-configuration.md) — servlet and filter configuration

## 1. Choose how to run EPS

| Option | Best for | Default database | Local URL |
| --- | --- | --- | --- |
| `bazel run //:run` | Quick local evaluation and development | Embedded Apache Derby | `http://localhost:8080/` |
| Deployable WAR on Tomcat 9 | A container or enterprise deployment | External database recommended | Depends on the WAR context path |
| `bin/build_and_start_docker_image.sh` | A local containerised demo | Container-local Apache Derby | `http://localhost:8888/` |

**For a production-scale system, use an external, supported database and a
persistent deployment.** Embedded Derby/HSQLDB and the Dockerfile's
container-local Derby database are demonstration options, not a production-scale
database architecture. The standalone Bazel runner is a convenience for local
use; deploy the WAR to Tomcat 9 or your container platform for a production
system.

## 2. Install the prerequisites

For the local standalone or WAR builds, install:

- **Git**
- **Java 21 or later**; check with `java -version`
- **Bazel or Bazelisk 7 or later** with Bzlmod support; check with
  `bazel --version` (or `bazelisk --version`)

The project uses Bazel and `MODULE.bazel`; there is no Maven `pom.xml` or
Gradle build to run. Bazel may download dependencies and a toolchain on the
first build, so allow network access.

For the WAR alternative, you also need a **Servlet 4.0-compatible container,
such as Tomcat 9**. EPS currently uses the `javax.servlet` API. Tomcat 10 and
other Jakarta-only containers are not a drop-in replacement without a separate
migration.

For Docker, install and start the Docker daemon. The supplied script builds the
WAR and image for you.

## 3. Clone the repository and build

```bash
git clone https://github.com/alsutton/enterprisepasswordsafe.git
cd enterprisepasswordsafe

# Optional but recommended: verify the development toolchain.
java -version
bazel --version

# Build all project targets.
bazel build //...
```

If you use Bazelisk, replace `bazel` with `bazelisk` in these commands. To run
the test suite before starting the application:

```bash
bazel test //...
```

## 4. Quick start: run the standalone application

From the repository root, run:

```bash
bazel run //:run
```

This command starts an embedded Tomcat 9 server at the root context and uses an
embedded Apache Derby database when no complete external database configuration
is supplied. On the first start, EPS creates and seeds the database, including
the default groups and administrator.

Wait for the startup messages, then open:

```text
http://localhost:8080/
```

If the root page redirects you, use `http://localhost:8080/Login`. The initial
credentials for a fresh database are:

```text
Username: admin
Password: admin
```

**Change the default `admin` password before using the instance for anything
other than a disposable local demo.** Use the profile/account controls after
logging in.

Keep the `bazel run` process running while you use the application. Press
**Ctrl-C** to stop it.

### Local state and port

The standalone runner stores its state in the gitignored `.standalone/`
directory in the workspace:

- `.standalone/derby/` contains the local Derby database.
- `.standalone/webapp/` is re-extracted from the WAR on every start; do not edit
  files there.
- `.standalone/tomcat/` contains Tomcat's working files and logs.

The database persists between standalone runs. To reset a disposable local
demo, stop the server, back up anything you need, and remove `.standalone/`.
This deletes the local demo data; do not do it on a database you need to keep.

If port `8080` is already in use, choose another numeric port:

```bash
EPS_STANDALONE_PORT=18080 bazel run //:run
```

Then open `http://localhost:18080/`. The port variable is used by the standalone
runner only; a separately deployed Tomcat or container has its own port
configuration.

## 5. Build and deploy the WAR (alternative)

Build the complete deployable archive with:

```bash
bazel build //src/main/webapp:eps_full_war
```

The resulting file is:

```text
bazel-bin/src/main/webapp/enterprisepasswordsafe.war
```

Deploy that WAR to Tomcat 9 or another Servlet 4.0-compatible container. The
WAR contains the application classes and runtime dependencies; the container
provides the Servlet and JSP APIs.

The context path depends on how you deploy it:

- Deploying it as `ROOT.war` gives the root context, for example
  `http://localhost:8080/`.
- Deploying it as `enterprisepasswordsafe.war` normally gives the
  `/enterprisepasswordsafe` context, for example
  `http://localhost:8080/enterprisepasswordsafe/`.

Use the same context path when constructing API URLs; the raw API mappings are
context-relative `/api/...` paths.

For a new, empty external database, the first request may display a database
configuration page with an **Initialise Database** button. Click it once to
create the schema and seed the default administrator, then log in with
`admin`/`admin` and change that password. The standalone runner performs its
initialisation during startup instead. Never initialise or reinitialise a
production database without a backup and a clear migration plan.

## 6. Run with Docker (alternative)

With Docker running, build the image with the top-level Bazel target and
start a container:

```bash
bazel run //:docker_image
docker run -it --rm -p 8888:8080 eps:latest
```

`bazel run //:docker_image` stages a hermetic build context from Bazel
outputs only — the repository `Dockerfile` and the WAR produced by
`//src/main/webapp:eps_full_war` — and builds the `eps:latest` image from
it; an optional first argument overrides the tag.
`bin/build_and_start_docker_image.sh` runs the same Bazel target and then
starts the container on the host's port `8888`.

Open `http://localhost:8888/` and use `admin`/`admin` for a fresh demo
database, then change the default password.

The Dockerfile's default database is Apache Derby at a path inside the
container. The supplied `docker run` command uses `--rm` and does not configure
a persistent database volume, so container-local demo data is not durable when
the container is removed. For a persistent local database, configure an
external database or provide an appropriate persistent volume; for production,
use an external supported database as described below.

The equivalent manual commands are documented in the [README](../README.md#running-the-eps).

## 7. Choose a database for local use or production

EPS selects a database abstraction layer (DAL) from `EPS_DATABASE_TYPE`.
Use the documented value exactly, and install the matching JDBC driver.

| `EPS_DATABASE_TYPE` | Typical use | Production-scale guidance |
| --- | --- | --- |
| `Apache Derby` | Default standalone and Docker demo | Use an external database for production scale |
| `HSQLDB` | Embedded/test or local evaluation | Prefer an external database for production scale |
| `PostgreSQL` | External enterprise database | Supported DAL; provide the PostgreSQL JDBC driver |
| `MySQL` | External enterprise database | Supported DAL; provide a compatible MySQL JDBC driver |
| `Oracle` | External enterprise database | Supported DAL; provide the Oracle JDBC driver |
| `DB2` | External enterprise database | Supported DAL; provide the DB2 JDBC driver |
| `SQL Server` | External enterprise database | Supported DAL; provide the SQL Server JDBC driver |
| `Other` | Custom database with generic SQL | Validate the generic DAL behaviour before relying on it |

`SupportedDatabase` also contains legacy `SQL Server 2000` and `SQL Server 2005`
mappings. For a new deployment, prefer a currently supported database and
version, and test the selected DAL rather than assuming every SQL dialect is
interchangeable. Unknown types fall back to the generic DAL; `Other` is not a
substitute for validating vendor-specific behaviour.

A production-scale deployment should also provide database backups, monitoring,
network security, connection capacity, and high availability as required by your
environment. EPS uses a connection pool, but the database service and its
operational controls remain your responsibility.

### JDBC driver requirements

EPS loads the configured driver with `Class.forName` when it creates the
connection pool. The driver must therefore be visible to the application or
container classloader.

The checked-in WAR dependencies include Derby and MariaDB JDBC drivers. For
PostgreSQL, Oracle, DB2, SQL Server, or another database, install or package the
vendor-supported driver with your deployment. If you use MySQL, verify that the
driver and JDBC URL are compatible with your chosen driver. Do not assume that
a driver is bundled merely because the database type is listed here.

## 8. Configure an external database

For an external database, complete these steps before starting EPS:

1. Create an empty database and a database user with the privileges EPS needs
   to create and update its schema.
2. Install the appropriate JDBC driver and confirm its class name from the
   driver vendor's documentation.
3. Set **all five** connection variables. A partial configuration is not valid;
   in particular, the standalone runner falls back to embedded Derby when the
   supplied configuration is incomplete.
4. Start EPS and check the startup log. It should report the intended database
   type, not silently fall back to Derby.
5. For a new database deployed as a WAR, use **Initialise Database** once if the
   configuration page requests it. The standalone runner initialises during
   startup.
6. After login, review **System → Database**. The current page displays the
   configured JDBC values and masks the password; change connection settings
   through your environment or deployment configuration and restart EPS.

For example, after installing the PostgreSQL JDBC driver, a Bash shell can use:

```bash
export EPS_DATABASE_TYPE='PostgreSQL'
export EPS_JDBC_DRIVER_CLASS='org.postgresql.Driver'
export EPS_JDBC_URL='jdbc:postgresql://db.example.com:5432/pwsafe'
export EPS_DATABASE_USERNAME='eps'
read -rsp 'EPS database password: ' EPS_DATABASE_PASSWORD; echo
export EPS_DATABASE_PASSWORD

bazel run //:run
```

Replace the example host, database, and user with your own values. For Docker
or Tomcat, inject the same variables through your secret-aware deployment
configuration; do not commit database passwords to the repository or image.
The standalone command is suitable for testing that connection, but use the WAR
or your container platform for a production-scale deployment.

## 9. Production checklist

Before moving beyond a local demo:

- Use a supported external database and its vendor JDBC driver; do not rely on
  embedded Derby/HSQLDB or container-local Derby for production-scale data.
- Deploy the WAR to Tomcat 9 or your supported container platform, with a
  persistent and backed-up database.
- Change `admin`/`admin`, protect database and application secrets, and use TLS
  or an appropriate reverse proxy.
- If something sits between users and EPS, read
  [client addresses and TLS behind a proxy or load balancer](#client-addresses-and-tls-behind-a-proxy-or-load-balancer)
  first: network zones and the session cookie both follow the socket peer, so a
  proxy has to be configured for either to mean what it appears to.
- Configure network zones, auditing/event-log settings, and email alerts as
  required by your security policy.
- Test schema upgrades and backup/restore procedures before upgrading or
  migrating a real database.
- Review the [manual](manual.htm) for access control, import/export, API, and
  credential-handling warnings.

### Client addresses and TLS behind a proxy or load balancer

Two security controls in EPS read the *peer of the socket*, never a request
header:

- **Network-zone login rules** — `HttpServletRequest.getRemoteAddr()` decides
  the per-user IP-zone restrictions, and the installation-wide default that
  decides for users with no rule of their own.
- **The session cookie's `Secure` flag** — set by the container when the request
  is secure (Tomcat: configured `secure` *or* `request.isSecure()`).

Terminate TLS in a proxy, load balancer or ingress in front of EPS and the peer
becomes that device, so both controls start describing the proxy instead of the
user: a DENY rule stops matching anybody, an ALLOW default stops meaning
anything, and the session cookie is issued without `Secure` because the
container only ever sees plain HTTP. Nothing in EPS reports that this has
happened — a deployment can look hardened and not be.

Configure the container to derive the client address and the original protocol
from headers, and to believe those headers only from proxies you name. For
Tomcat 9, in the `<Host>` element of `server.xml`:

```xml
<Valve className="org.apache.catalina.valves.RemoteIpValve"
       internalProxies="10\.0\.0\.12"
       remoteIpHeader="x-forwarded-for"
       protocolHeader="x-forwarded-proto" />
```

- Narrow `internalProxies` to your proxy's address. It is a regular expression,
  and the default covers every private range, so any proxy you did not intend to
  trust — including a client that reaches the container directly — gets to choose
  the address EPS authorises against.
- `protocolHeader` is what makes `request.isSecure()`, and so the `Secure`
  cookie flag, reflect the scheme the client actually used. Add Tomcat's
  `SSLValve` as well if certificate information is needed.
- Nothing above is a control if a client can reach the container port without
  going through the proxy. Block that path at the network.

EPS deliberately does not read `X-Forwarded-For` itself: until a container has
been told which hops may name a client, that header is client input, and
`VerifyLoginTests` fails if the login flow ever starts reading it.

Both the standalone runner (`bazel run //:run`) and the Docker image listen for
plain HTTP, so on those the cookie is only flagged `Secure` when something in
front terminates TLS and forwards the protocol.

To check what a deployment actually presents: log in and read the audit event the
login wrote — it names the address the zone rule was applied to — and look at the
`JSESSIONID` cookie in the browser, which should be `HttpOnly` and, on an HTTPS
URL, `Secure`.

## 10. Troubleshooting

| Symptom | What to check |
| --- | --- |
| Port `8080` is already in use | Set `EPS_STANDALONE_PORT` to a free numeric port, such as `18080`. |
| `Could not find src/main/webapp/enterprisepasswordsafe.war` | Start through `bazel run //:run` from the workspace; do not invoke the runner directly with a manually assembled classpath. |
| The database configuration page appears | Check all five database variables, driver availability, database reachability, and credentials. For a new empty database, initialise it once. |
| `ClassNotFoundException` for the JDBC driver | Install/package the driver so it is visible to the EPS or container classloader. |
| The standalone runner uses Derby unexpectedly | Check that all five external database variables are set and valid; incomplete configuration causes the local Derby fallback. |
| Tomcat 10/Jakarta errors | Use Tomcat 9/Servlet 4.0 for the current `javax.servlet` application, or plan the separate Jakarta migration. |
| Docker demo data disappears | The default Derby database is container-local and the supplied run command has no persistent volume; configure external storage or a volume. |
| The first request is slow | Schema creation, seeding, and JSP compilation can take time on first startup; wait and retry. |

## 11. Next steps

Once the login page works, explore the password hierarchy and administration
pages using the [manual](manual.htm). For servlet registrations and filter
ordering, see [Spring web configuration](spring-web-configuration.md). For the
complete build and configuration reference, return to the
[README](../README.md).

# Enterprise Password Safe

## License

The Copyright (c) 2001-2027 Al Sutton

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

### Current Development State

This is very much pre-release. The code is undergoing significant and widespread
updates to modernise it's use of Java and current cryptographic best practices.

### What is it?

The Enterprise Password Safe was sold by several companies from the mid-2000's through to 2014 and was used by customers from small businesses to multi-nationals and parts of government agencies around the globe. It is a multi-user, audited password storage solution with user and group access controls.

### How does it work?

The Enterprise Password Safe (EPS) uses a cryptographic chain to enforce password access; A key is derived from the users password which decrypts a user specific AES key. The user key is then used to decrypt the AES keys for the groups the user belongs to, and then the users AES key and the AES keys of the groups they belong to, can be used to decrypt the RSA public key (for read access), and RSA private key (for write access) associated with a password.

The key pair for each password is different, and the keys are encrypted with each group or user AES key that have access rules for that password.

### Technical Details

The EPS is written in Java and built using [Bazel](https://bazel.build). It uses JDBC to talk to the database which is used to store the information via a custom database abstraction layer which handles the translation of EPS requests into a database specific format. The EPS includes support for Apache Derby, DB2, HSQLDB, JavaDB, MySQL, Oracle 8i, Postgresql, and SQL Server.

## Building with Bazel

The project now uses Bazel as its primary build system.

### Prerequisites

- Install Bazel (or Bazelisk) version 7+.
- Java 21 (or later) installed.

### Build

```bash
bazel build //...
```

### Test

```bash
bazel test //...
```

### Generate WAR

```bash
bazel build //src/main/webapp:eps_full_war
```

The resulting archive (`bazel-bin/src/main/webapp/enterprisepasswordsafe.war`) is a deployable WAR: the web application tree plus the application classes and the runtime dependency jars under `WEB-INF/lib`. It can be served by a Servlet 4.0-compatible container such as Tomcat 9.

The `eps_war` target additionally exists and contains only the web application tree (JSP pages, static resources and the `WEB-INF` configuration) without the compiled classes or dependency jars. The standalone runner (`//:run`) extracts and serves the complete `eps_full_war` archive.

### Web component configuration

Servlet and filter registrations are declared with `eps.web.*` properties in
`src/main/resources/application.properties`; `WEB-INF/web.xml` retains container
settings. This configures the existing Servlet components through Spring Boot,
without replacing their request handling with Spring MVC. See
[Spring Boot web configuration](docs/spring-web-configuration.md) for the
property format, filter ordering, and compatibility notes.

### Run standalone

```bash
bazel run //:run
```

This starts Enterprise Password Safe on an embedded Tomcat together with all of the infrastructure it needs, in a single command. When the `EPS_*` database environment variables (see [Configuration](#configuration)) are not set, an embedded Apache Derby database is created under `.standalone/derby` in the workspace; the schema and the default groups/admin user are seeded on the first start and the data persists between runs. The EPS is then available at `http://localhost:8080/` (default username/password: `admin`/`admin`).

To use an external database instead, set the environment variables from the Configuration section; the server fails fast if the configured database is unreachable.

The HTTP port can be changed with the `EPS_STANDALONE_PORT` environment variable (defaults to `8080`), e.g.:

```bash
EPS_STANDALONE_PORT=9090 bazel run //:run
```

All runtime state (the Derby database, the extracted web application and Tomcat's working directories) is kept under the gitignored `.standalone/` directory in the workspace. Stop the server with Ctrl-C.

For more details see the `MODULE.bazel` and `BUILD.bazel` files in the repository root.

### Configuration

The EPS stores it's runtime configuration information in the database configured via environment variables.

The following environment variables are required for the EPS to operate;

| Name | Value |
| ---- |:-----:|
| EPS_DATABASE_TYPE     | The type of database being accessed. <br/>Valid values are `Apache Derby`, `DB2`, `HSQLDB`, `MySQL`, `Oracle`, `PostgreSQL`, `SQL Server`, `Other`. |
| EPS_JDBC_DRIVER_CLASS | The JDBC Driver class for the driver used to access the database<br/>(e.g. `org.apache.derby.jdbc.EmbeddedDriver` for an Apache Derby database) |
| EPS_JDBC_URL          | The JDBC URL to use to connect to the database (e.g. `jdbc:derby:/tmp/pwsafe-hsqldb;create=true`) |
| EPS_DATABASE_USERNAME | The username to use to connect to the database |
| EPS_DATABASE_PASSWORD | The password to use to connect to the database |


Please ensure that you install any appropriate libraries to support the JDBC Driver you are using.


## Running the EPS

The EPS can be deployed with Docker using the top-level Bazel target. The
image is built from a hermetically staged context — the repository
`Dockerfile` and the deployable WAR produced by
`//src/main/webapp:eps_full_war` — so its contents are fully determined by
the build:

```bash
$ bazel run //:docker_image            # builds eps:latest
$ docker run -it --rm -p 8888:8080 eps:latest
```

An optional first argument overrides the image tag
(`bazel run //:docker_image -- eps:mytag`).

The image (Tomcat 9 on JDK 21) bundles everything needed to stand up a test
system: the complete web application plus the embedded Apache Derby and
MariaDB/MySQL JDBC drivers. By default it runs against an embedded Derby
database under `/eps-db`, seeded on first start with the default groups and
the `admin`/`admin` user.

The database is configured at runtime through the environment variables
documented in [Configuration](#configuration); override them to point the
container at an external database instead — the JDBC driver for the external
database must be present in the WAR's `WEB-INF/lib`. Mount a volume at
`/eps-db` (e.g. `-v eps-db:/eps-db`) to keep the embedded database between
container restarts.

`bin/build_and_start_docker_image.sh` builds the image with the Bazel target
and starts it on `http://localhost:8888/`.

### Contributions

Pull requests are welcome. If you're planning to implement a new feature or work on a change, please make sure you open an issue for it and comment that you're working on it to avoid multiple people working on the same thing and producing incompatible implementations.

## Quality Indicators

#### Build
[![build-and-test](https://github.com/alsutton/enterprisepasswordsafe/actions/workflows/bazel.yml/badge.svg)](https://github.com/alsutton/enterprisepasswordsafe/actions/workflows/bazel.yml)

#### Code Metrics
[![Maintainability](https://api.codeclimate.com/v1/badges/6b1eb77eaef47517d783/maintainability)](https://codeclimate.com/github/alsutton/enterprisepasswordsafe/maintainability)
[![Test Coverage](https://qlty.sh/gh/alsutton/projects/enterprisepasswordsafe/coverage.svg)](https://qlty.sh/gh/alsutton/projects/enterprisepasswordsafe)

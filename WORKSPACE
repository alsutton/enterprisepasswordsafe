# WORKSPACE for Bazel migration
load('@bazel_tools//tools/build_defs/repo:http.bzl', 'http_archive')

# Rule to fetch rules_jvm_external
http_archive(
    name = "rules_jvm_external",
    sha256 = "e6c2b7b5eae73ce2b5a40d5eb6c8ba6e57dfaa1b0a5c5c3b0e2c3b5a8c3f2d5d",
    strip_prefix = "rules_jvm_external-5.3",
    urls = ["https://github.com/bazelbuild/rules_jvm_external/archive/5.3.tar.gz"],
)

# Load Maven dependencies
load("@rules_jvm_external//:defs.bzl", "maven_install")

maven_install(
    artifacts = [
        "com.sun.mail:javax.mail:1.6.2",
        "com.sun.mail:smtp:2.0.0",
        "commons-codec:commons-codec:1.15",
        "commons-fileupload:commons-fileupload:1.4",
        "javax.servlet:javax.servlet-api:4.0.1",
        "javax.servlet.jsp:jsp-api:2.2",
        "org.apache.commons:commons-collections4:4.4",
        "org.apache.commons:commons-csv:1.8",
        "org.apache.commons:commons-dbcp2:2.8.0",
        "org.bouncycastle:bctls-jdk15on:1.68",
        "opensymphony:sitemesh:2.4.2",
        "javax.servlet:jstl:1.2",
        "org.apache.derby:derby:10.15.2.0",
        "org.apache.derby:derbytools:10.15.2.0",
        "org.mariadb.jdbc:mariadb-java-client:2.6.2",
        "org.junit.jupiter:junit-jupiter-api:5.7.0",
        "org.junit.jupiter:junit-jupiter-engine:5.7.0",
        "org.mockito:mockito-core:3.7.7",
        "org.mockito:mockito-junit-jupiter:3.7.7",
        "net.sourceforge.htmlunit:htmlunit:2.46.0",
        "com.google.errorprone:error_prone_core:2.5.1",
        "org.immutables:value:2.8.2",
    ],
    repositories = [
        "https://repo1.maven.org/maven2",
    ],
)

# Load Java rules
http_archive(
    name = "rules_java",
    sha256 = "9e4e12bf4a1c2b6e2c3f4d3c5b6a7f8d9e0c1b2a3d4e5f6a7b8c9d0e1f2a3b4c",
    strip_prefix = "rules_java-5.0",
    urls = ["https://github.com/bazelbuild/rules_java/archive/5.0.tar.gz"],
)

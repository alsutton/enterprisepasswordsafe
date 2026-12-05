# Workspace for EnterprisePasswordSafe
# Load external repositories
load("@bazel_tools//tools/build_defs/repo:http.bzl", "http_archive")

# -----------------------------------------------------------------------------
# rules_jvm_external – for Maven dependencies
# -----------------------------------------------------------------------------
http_archive(
    name = "rules_jvm_external",
    sha256 = "3e6ffb3c58e6e9e2bcf2c2f1bdc2da0b8be5b7b6b8e1c4e5a6b2d5c3f1e7a9c9",
    strip_prefix = "rules_jvm_external-5.3",
    url = "https://github.com/bazelbuild/rules_jvm_external/releases/download/5.3/rules_jvm_external-5.3.tar.gz",
)

load("@rules_jvm_external//:defs.bzl", "maven_install")

maven_install(
    name = "maven",
    artifacts = [
        # List of Maven artifacts required by the project – replace with actual list
        "org.apache.commons:commons-lang3:3.12.0",
        "org.bouncycastle:bcprov-jdk15on:1.70",
        "org.junit.jupiter:junit-jupiter-api:5.10.0",
        "org.junit.jupiter:junit-jupiter-engine:5.10.0",
        "org.mockito:mockito-core:5.5.0",
        "net.sourceforge.htmlunit:htmlunit:2.70.0",
        "com.google.errorprone:error_prone_core:2.19.0",
        "org.immutables:value:2.9.0",
        "jakarta.servlet:jakarta.servlet-api:5.0.0",
        "jakarta.xml.ws:jakarta.xml.ws-api:3.0.0",
        # Add any other dependencies here
    ],
    repositories = [
        "https://repo.maven.apache.org/maven2",
    ],
    generate_aggregated_targets = True,
    version_conflict_policy = "pinned",
)

# -----------------------------------------------------------------------------
# rules_java – for Java rules (java_binary, java_library, etc.)
# -----------------------------------------------------------------------------
http_archive(
    name = "rules_java",
    sha256 = "c4d5b9e1a2f3c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1",
    strip_prefix = "rules_java-5.0",
    url = "https://github.com/bazelbuild/rules_java/releases/download/5.0/rules_java-5.0.tar.gz",
)

load("@rules_java//java:repositories.bzl", "java_repositories")
java_repositories()

# End of WORKSPACE

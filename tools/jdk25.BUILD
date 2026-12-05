# BUILD file for the hermetic Zulu JDK 25 repository (see //MODULE.bazel).
#
# This repository provides a full JDK that takes over the Java *bootstrap*
# toolchain resolution. That resolution defaults to
# java_runtime_version="local_jdk", and rules_java's own local_jdk toolchain
# is auto-detected from the machine's JAVA_HOME/PATH — unreliable, or simply
# absent, on machines without a system JDK (in which case its platform
# classpath extraction produces a JAR missing java/* and java.desktop fails
# to compile). Registering this repository's bootstrap toolchain from the
# root MODULE.bazel makes Java builds hermetic on linux/x86_64.
#
# Structure mirrors @rules_java//toolchains:jdk_build_file.bzl.

package(default_visibility = ["//visibility:public"])

exports_files(["BUILD.bazel"])

load("@rules_java//java/toolchains:java_runtime.bzl", "java_runtime")

filegroup(
    name = "jdk-bin",
    srcs = glob(
        ["bin/**"],
        # The JDK on Windows sometimes contains a directory called
        # "%systemroot%", which is not a valid label.
        exclude = ["**/*%*/**"],
    ),
)

# This folder holds security policies.
filegroup(
    name = "jdk-conf",
    srcs = glob(["conf/**"], allow_empty = True),
)

filegroup(
    name = "jdk-include",
    srcs = glob(["include/**"], allow_empty = True),
)

filegroup(
    name = "jdk-lib",
    srcs = glob(["lib/**", "release"], allow_empty = True),
)

filegroup(
    name = "jre",
    srcs = glob(
        ["jre/bin/**", "jre/lib/**"],
        allow_empty = True,
    ),
)

filegroup(
    name = "jdk-jmods",
    srcs = glob(["jmods/**"], allow_empty = True),
)

java_runtime(
    name = "jdk",
    srcs = [
        ":jdk-bin",
        ":jdk-conf",
        ":jdk-include",
        ":jdk-lib",
        ":jre",
        ":jdk-jmods",
    ],
    # Provide the 'java' binary explicitly so that the correct path is used
    # by Bazel even when the host platform differs from the execution
    # platform. Exactly one of the two globs will be empty depending on the
    # host platform.
    java = glob(["bin/java.exe", "bin/java"], allow_empty = True)[0],
    version = 25,
)

# java_runtime_version="local_jdk" is the value used when resolving the
# bootstrap runtime toolchain with the default flags (see rules_java's
# bootclasspath transition, which passes an unversioned runtime version
# straight through). Matching it here lets this toolchain win that resolution.
config_setting(
    name = "local_jdk_name_setting",
    values = {"java_runtime_version": "local_jdk"},
    visibility = ["//visibility:private"],
)

# Restricted to the platform this JDK archive actually provides; on other
# hosts the toolchain is incompatible and rules_java's registrations apply.
toolchain(
    name = "bootstrap_runtime_toolchain_definition",
    target_compatible_with = [
        "@platforms//os:linux",
        "@platforms//cpu:x86_64",
    ],
    target_settings = [":local_jdk_name_setting"],
    toolchain_type = "@bazel_tools//tools/jdk:bootstrap_runtime_toolchain_type",
    toolchain = ":jdk",
)

#!/usr/bin/env bash
# Copyright (c) 2001-2027 Al Sutton
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

# Generate a JaCoCo XML report from the Java tests in this repository.
#
# Usage (from the repository root):
#   tools/generate_coverage_report.sh
#   tools/generate_coverage_report.sh //:date_formatter_tests
#
# Optional environment variables:
#   EPS_COVERAGE_OUTPUT_DIR  Report directory (default: build/coverage)
#
# Bazel's Java coverage runner writes one raw JaCoCo execution file per test
# JVM. A local TestRunner strategy keeps those files accessible after the
# coverage invocation. The original, non-instrumented application jar is saved
# before coverage so JaCoCo can analyze the original class bytes.

set -euo pipefail

if [[ ! -f MODULE.bazel || ! -f BUILD.bazel ]]; then
    echo "Run this script from the Enterprise Password Safe repository root." >&2
    exit 2
fi

output_dir="${EPS_COVERAGE_OUTPUT_DIR:-build/coverage}"
mkdir -p "$output_dir"
output_dir="$(realpath "$output_dir")"
workspace="$(realpath .)"
if [[ "$output_dir" == "/" || "$output_dir" == "$workspace" ]]; then
    echo "Refusing to use an unsafe coverage output directory: $output_dir" >&2
    exit 2
fi
rm -rf "$output_dir"
mkdir -p "$output_dir"

# Save the original classes before Bazel creates its instrumented coverage
# configuration. The CLI must analyze these classes, not Bazel's metadata jar
# containing .class.uninstrumented entries.
bazel build //:enterprise_password_safe //:jacoco_cli
bazel_bin="$(bazel info bazel-bin)"
cp "$bazel_bin/libenterprise_password_safe.jar" "$output_dir/classes-original.jar"

# Immutables generates Immutable* classes whose Java sources are not present
# in the checkout. Exclude only those generated classes; handwritten classes
# in the same package remain in the report. This also prevents Qlty from
# receiving source paths that cannot be validated against the repository.
python3 - "$output_dir/classes-original.jar" "$output_dir/classes.jar" <<'PY'
import sys
import zipfile

source, destination = sys.argv[1:]
generated_prefix = "com/enterprisepasswordsafe/database/derived/Immutable"
with zipfile.ZipFile(source, "r") as original, zipfile.ZipFile(destination, "w") as filtered:
    for entry in original.infolist():
        if entry.filename.startswith(generated_prefix) and entry.filename.endswith(".class"):
            continue
        filtered.writestr(entry, original.read(entry.filename))
PY

# Do not merge execution data left by an earlier local coverage run.
bazel_testlogs="$(bazel info bazel-testlogs)"
coverage_temp="$bazel_testlogs/_coverage"
rm -rf "$coverage_temp"

targets=("$@")
if (( ${#targets[@]} == 0 )); then
    targets=(//...)
fi

bazel coverage "${targets[@]}" \
    --nocache_test_results \
    --save_temps \
    --combined_report=none \
    --strategy=TestRunner=local \
    --instrumentation_filter='-/javatests[/:],-/test/java[/:]' \
    --test_output=errors

mapfile -d '' exec_files < <(
    find -L "$coverage_temp" -type f -name '*.exec' -size +0c -print0
)
if (( ${#exec_files[@]} == 0 )); then
    echo "No JaCoCo execution files were produced under $coverage_temp" >&2
    exit 1
fi

printf 'Merging %d JaCoCo execution file(s)...\n' "${#exec_files[@]}"
bazel run //:jacoco_cli -- \
    merge \
    --destfile "$output_dir/merged.exec" \
    "${exec_files[@]}"

source_args=(
    --sourcefiles "$(realpath src/main/java)"
)

bazel run //:jacoco_cli -- \
    report "$output_dir/merged.exec" \
    --classfiles "$output_dir/classes.jar" \
    "${source_args[@]}" \
    --xml "$output_dir/jacoco.xml"

# Validate the report and make the line-coverage result visible in CI logs.
python3 - "$output_dir/jacoco.xml" <<'PY'
import sys
import xml.etree.ElementTree as ET

path = sys.argv[1]
root = ET.parse(path).getroot()
if root.tag != "report":
    raise SystemExit(f"Unexpected JaCoCo report root element: {root.tag}")
line_counters = [
    counter for counter in root.findall("counter")
    if counter.attrib.get("type") == "LINE"
]
if not line_counters:
    raise SystemExit("JaCoCo report contains no line counters")
covered = sum(int(counter.attrib["covered"]) for counter in line_counters)
missed = sum(int(counter.attrib["missed"]) for counter in line_counters)
total = covered + missed
if total == 0:
    raise SystemExit("JaCoCo report contains no coverable lines")
if covered == 0:
    raise SystemExit("JaCoCo report contains no covered lines; check instrumentation")
percentage = 100.0 * covered / total
print(f"JaCoCo line coverage: {percentage:.2f}% ({covered}/{total} lines)")
print(f"Report: {path}")
PY

# API reference

[Project overview and installation](../README.md) ·
[Design](design.md) · [Analysis coverage and limits](analysis-limits.md)

The examples use the source layout and three functions from the
[quick start](../README.md#quick-start). Run them from the directory containing
`example_lib/`.

## Whole-package CLI

```shell
vppdetector example_lib
vppdetector example_lib --output report.json
```

| Argument | Meaning |
| --- | --- |
| `package_root` | Source directory or Python source file to scan. |
| `--import-root` | Directory used to form Python module names; may be repeated. |
| `--max-depth` | Positive forwarding-hop limit, default five. Source-resolved return-producing calls also count as hops. |
| `--output` | JSON destination in an existing directory. Without it, the report is printed to standard output. |

Run `vppdetector --help` for the option list. From a source checkout, install
the project in editable mode and run the same command.

## Python interfaces

`scan_package()`, `scan_api()` and `assess_change()` accept a source path
(`str` or `pathlib.Path`) or a `SourceContext`. All three accept keyword-only
`import_roots`, `max_depth` and `context` arguments. `max_depth` defaults to
five and must be a positive integer.

### Whole-library scan

`scan_package(package_root, *, import_roots=None, max_depth=5, context=None)`
returns a `ScanReport`.

```python
from vppdetector import scan_package

report = scan_package("example_lib")
print(report.has_vpp)
for finding in report.findings:
    print(finding.function, finding.parameter_kind, finding.target)
    for step in finding.path:
        print(step.function, step.callee_expression, step.callsite)
```

### On-demand API scan

`scan_api(package_root, target_api, *, import_roots=None, max_depth=5, context=None)`
returns a `ScanReport` for the selected `FunctionIdentity`.

```python
from pathlib import Path

from vppdetector import AnalysisContext, FunctionIdentity, SourceContext, scan_api

source = SourceContext(Path("example_lib"))
context = AnalysisContext.from_source(source)
report = scan_api(
    source,
    FunctionIdentity("example.api", "wrapper"),
    context=context,
)
print(report.has_vpp)
```

On-demand scans resolve the requested API to its source implementation.
Findings retain the requested API identity, while path steps identify the
implementations along the forwarding path.

### Scan report

Python callers receive a `ScanReport`; the standalone CLI serializes it to
JSON.

| Field | Meaning |
| --- | --- |
| `source` | Source scope and import roots used by the scan. |
| `has_vpp` | Whether at least one structural finding was detected. |
| `functions_scanned` | Indexed, non-overload function entries considered in this scope. |
| `variadic_functions` | Variadic entries with their parameter names and `VariadicKind` channels. |
| `findings` | Root API, variadic channel, downstream target, source locations and forwarding path. |
| `boundaries` | Unresolved targets, unsupported effects and other analysis limits. |
| `coverage` | One `VariadicCoverage` record per root variadic channel: observed status, finding count and boundary codes. |
| `target_api` / `resolved_api` | Requested and resolved implementation identities for an on-demand scan. Both are `None` for a whole-package scan. |
| `analyzer_schema_version` | PCResolve program-fact schema version. |

For an API scan, `target_api` retains the requested identity. When resolution
succeeds, `resolved_api` identifies the implementation. When it is `None`,
inspect `boundaries` for the cause. A `target_api_unavailable` boundary names
the requested API in its `function` field when resolution returns no scannable
implementation. A producer lookup failure can instead yield `flow_analysis_failed`
for the same API. If the source scope contains no Python
files, `no_python_sources` describes the scope and its `function` is `None`.
In whole-package CLI output, both identity fields are present and set to `null`.

Each `ForwardingFinding` retains the root function, variadic parameter name and
kind, callee expression, callsite, target, reason code and path.
`ForwardingStep` records a source or proven builtin-protocol hop. Findings and steps retain
`target_status`; findings can also retain target candidates and receiver-type
evidence.

Paths may include source-proven builtin copy/conversion steps. These steps use
the `builtins` module, omit unavailable source locations and retain
`target_status="local_container_protocol"`. Each copy/conversion consumes one
forwarding hop, including copies composed with source-return and closure paths.

Scan boundaries retain the implementation owner in `function` and, when a
root channel is known, its `root_function`, `parameter_name` and
`parameter_kind`. API scans use the requested identity for the root and the
actual implementation for the diagnostic owner. Source-scope boundaries and
assessment boundaries need not have a root channel.

`VariadicCoverage.status` is `unavailable` when the root flow analysis fails,
`limited` when relevant or source-scope boundaries are recorded, and
`no_known_boundary` otherwise. The last status means no limitation was
recorded by the supported analysis; it does not establish complete coverage
or prove a negative. Findings can coexist with either of the other recorded
limits. Each record also retains `finding_count`, unique `boundary_codes`
and, for an API alias, its `implementation`. When the requested API is missing
or the source scope is empty, `coverage` is empty and `boundaries` explains why.

Enums serialize to lowercase strings, such as `var_keyword`; paths serialize
to strings and tuples to arrays. See
[result interpretation](analysis-limits.md#interpreting-scan-results) for the
difference between findings and analysis boundaries.

## Source identities and contexts

`SourceContext.package_root` selects the source scope. An import root is the
directory relative to which Python module names are formed, not necessarily
the package directory itself.

`SourceContext.dependency_modules` optionally names external module namespaces
to include while discovering source dependencies; it defaults to an empty
tuple. The corresponding files must still be resolvable through the configured
import roots, and normal source and analysis limits continue to apply.

`SourceContext.target_python_version` optionally specifies the analyzed
environment's Python version as a `(major, minor, micro)` tuple of nonnegative
integers, for example `SourceContext(Path("example_lib"),
target_python_version=(3, 8, 18))`. It defaults to `None` when the version is
unknown; invalid values raise `ValueError`. VPPDetector passes this value to
PCResolve when its `FlowAnalyzer` supports the parameter. Older PCResolve
versions retain their existing behavior and do not use the target version.

In the quick-start example, the module is `example.api`, the function's
`qualname` is `wrapper`, and its file is `example_lib/example/api.py`.
For methods, use a qualified name such as `Client.fetch`.

| Source scope | Default import root |
| --- | --- |
| Package directory containing `__init__.py` | Its parent directory. |
| Project directory containing `src/` | The `src/` directory. |
| Other source directory | The directory itself. |
| One source file | Its parent directory. |

Supply `SourceContext(..., import_roots=(Path(...),))` or CLI `--import-root`
when these defaults do not match the source layout. A `FunctionIdentity` can
include `file_path` and `lineno`: the file must lie within the source scope,
and the line must match the indexed definition. The file identifies library
implementation code, not a client file.

### Reusable analysis context

Within one context, syntax queries reuse source structures while compatibility
proofs remain specific to each call. When PCResolve supports a shared
`SourceStore`, source preparation and value-flow analysis reuse compatible ASTs
through that explicit interface. Decoding policies and the selected file set
remain separate, and reads still validate content. Older supported PCResolve
versions retain independent source preparation.

`AnalysisContext.from_source(source)` prepares a full-source context for
whole-package scanning or multiple on-demand analyses in the same source
version.

When the implementation file is known, prepare a smaller context:

```python
from pathlib import Path

from vppdetector import AnalysisContext, FunctionIdentity, SourceContext, scan_api

source = SourceContext(Path("example_lib"))
target = FunctionIdentity(
    "example.api", "wrapper", file_path=source.package_root / "example" / "api.py"
)
context = AnalysisContext.for_api(source, target)
report = scan_api(source, target, context=context)
print(report.has_vpp)
```

`for_api()` indexes the located file, package initializers and explicit imports
within the source root. It can also include explicitly configured external
dependencies and discover external sources reached by supported forwarding
calls through the configured import roots. See [source selection limits](analysis-limits.md#source-scope-boundaries)
for the bounds. It also works with `assess_change()`. Without a file hint it
uses full-source preparation.

For a concrete invocation, `CallContext` can additionally carry independently
established `known_conditions`, `known_targets`, or `observed_keyword_checks`.
`ObservedKeywordCheck` is an explicit trusted trace record, including the exact
original call, entry/checker identities, primitive selected value, mapping and
lookup slots, uncaught exception, raise span and source hashes. Assess checks
it against PCResolve's neutral source guard before reporting an
`observed_keyword_validation_rejection`. It does not execute a client script
or collect these observations. These facts apply only to this invocation and
never populate scan caches. See [supplied call facts](analysis-limits.md#supplied-call-facts)
for the guarantees and limits. An assessment requiring these facts must be
reported separately from unaided static results.

A context must use the requested source root, import roots, and target Python
version. A mismatch raises `ValueError`. Reuse it only for definitions and
dependencies already in its fixed file set and while the source snapshot is
unchanged. An entry outside that set needs a new context or a full-source
context. Whole-package scanning requires a full-source context.

Reusing a context checks the selected files' content hashes before consulting
cached results. An edited or deleted selected file raises `ValueError`; a
full-source context also detects added source files. Create a new context after
changing the source. An API-scoped context promises freshness for its selected
file set; changes elsewhere require preparing another context when they matter
to the requested scope.

Cached PCResolve facts are read-only. A missing required fact contract produces
`pcresolve_fact_contract_unavailable` boundaries and an unresolved assessment,
as described in the [fact consumption contract](fact-contract.md).

## Parameter-level assessment

`assess_change(source, target_api, change, call, *, import_roots=None, max_depth=5, context=None)`
returns a `ParameterAssessment`.

| Input | Meaning |
| --- | --- |
| `source` | New source snapshot as a path or `SourceContext`. |
| `target_api` | Selected API as a `FunctionIdentity`. |
| `change` | One supplied `ParameterChange`: `ChangeKind.DELETE` or `ChangeKind.RENAME`. |
| `call` | Original call expression, `ast.Call` or `CallContext`. |

A `ParameterChange` includes `old_name`; a rename also requires `new_name`.
Its optional `old_position` selects a zero-based position in the original
call's expanded positional argument list. An implicit method receiver is not
part of that list; an explicitly supplied receiver in an unbound call is.
The caller supplies this position; assessment does not infer it from versions
or parameter names.

An explicitly supplied `old_name` selects keyword assessment through
`**kwargs`, even when position metadata is present. Otherwise, `old_position`
selects an element captured by the new implementation's `*args`. A position
still bound to an explicit new parameter, an absent position or an unknown
expansion remains unresolved.

Finite tuple/list expansions, aliases, constant indices and slices, and
same-kind sequence concatenation retain element order. For example, with
`forward(*args)` calling `target(first=0)`, `forward(7)` handles element zero;
`forward(7, 9)` rejects element one. The structural forwarding pattern alone
does not determine either result.

```python
from pathlib import Path

from vppdetector import (
    AnalysisContext,
    ChangeKind,
    FunctionIdentity,
    ParameterChange,
    SourceContext,
    assess_change,
)

source = SourceContext(Path("example_lib"))
target = FunctionIdentity(
    "example.api", "wrapper", file_path=source.package_root / "example" / "api.py"
)
context = AnalysisContext.for_api(source, target)

assessment = assess_change(
    source,
    target,
    ParameterChange(ChangeKind.DELETE, "obsolete"),
    "wrapper(obsolete=7)",
    context=context,
)
print(assessment.state.value)  # rejected
```

For the same source, `wrapper(allowed=7)` with a supplied change for `allowed`
is `handled`, as is `consumed(obsolete=7)` with a change for `obsolete`.
Assessment can run directly, without a structural scan first.

### Assessment result

`ParameterAssessment` retains `target_api`, `resolved_api`, `change`, the
normalized original `call_text` and an optional `callsite`. Its `state` is a
`ParameterState` enum with serialized values `handled`, `rejected`, `ignored`
and `unknown`, plus `not_entered` for an unrelated, proved entry binding failure
that prevents assessment. For a selected keyword captured by `**kwargs`, an
unrelated duplicate entry binding can instead be treated as an unknown value
while assessment continues.
`reason` explains the outcome; `evidence` records supporting
bindings, uses and paths, and `boundaries` records analysis limits.

Evidence with reason `normal_path_precondition` retains a condition required
to proceed past a supported unrelated error-only guard. It is not an observed
guard value. The result then describes parameter handling on that normal path;
see [normal-path preconditions](analysis-limits.md#normal-path-preconditions).

Evidence with reason `source_classmethod_binding` records PCResolve's
source-snapshot assumptions for static classmethod signature binding. It does
not represent an observed runtime target; see
[binding evidence](analysis-limits.md#supplied-call-facts).

Evidence with reason `ordinary_container_forwarding` records a supported helper
hop carrying the selected finite dictionary or sequence contents. It is not a
rejection or acceptance by itself. `proven_guard_rejection` records an explicit
exception on a supported captured-key rejection branch; it does not establish
that a proposed parameter deletion makes the entire program run successfully.

See [assessment states](analysis-limits.md#assessment-states) for the meaning
of each result.

### Additional call facts

`CallContext` can carry finite facts specific to the supplied call:

- `bound_receiver`: overrides the indexed method convention for an unbound call.
- `known_values`: trusted primitive constants under source parameter names or
  receiver attribute paths, such as `(("self.closed", False),)`.
- `known_targets`: exact library `SourceSpan` locations paired with confirmed
  `FunctionIdentity` implementations.
- `callsite`: optional full `SourceSpan` of the original call. When available,
  assess asks PCResolve for bounded caller literals. It matches the exact call
  syntax, import-backed API identity, argument slots, source spans and current
  source hash before using a value. These are static, source-conditioned facts,
  with assumptions recorded as `source_caller_arguments` evidence. The current
  reader covers plain module-prefix imports and literal/alias assignments;
  dynamic construction, mutations and effectful prefixes retain boundaries.
  Missing or mismatched facts preserve syntax-only assessment. Caller facts
  never enter library flow or scan caches. Selected containers still require
  separate identity/element tracking and are not promoted to scalar values.
- `execution_directory`: optional absolute path used as the base directory for
  relative file paths in supported caller-side file-read facts. Without it,
  those file contents are not recovered, though other caller facts may still
  apply.
- `observed_normal_returns`: bounded `ObservedNormalReturn` attestations for an
  actual source-frame entry and normal dictionary return of the same original
  call. The record includes the selected primitive, exact return span and source
  hashes. HANDLED additionally requires a matching PCResolve fresh-mapping
  retention proof; an observation alone is insufficient. These facts are trusted
  caller input and are reported as observation-assisted evidence.
- `observed_container_predicates`: bounded `ObservedContainerPredicate` records
  for completed truth, membership or builtin-length predicates on an exact
  builtin dictionary or tuple. The caller independently confirms the selected
  element's origin, original-call normal completion, predicate outcome and
  source hashes. Assess matches these against PCResolve source obligations;
  missing or conflicting evidence remains unknown. This supplies a concrete
  consumption witness without serializing argument values or object graphs.
- `observed_attribute_retentions`: bounded `ObservedAttributeRetention` records
  for an original class invocation that completes normally and retains the
  same keyword capture and selected primitive in the returned instance's plain
  attribute state. A matching PCResolve constructor-store obligation is also
  required; the caller independently confirms construction and attribute
  protocols, original receiver identity, completed store and final retention.
- `observed_capture_rejections`: bounded `ObservedCaptureRejection` records for
  an actual nonempty-dictionary rejection guard. The selected original primitive,
  exact builtin dictionary type, completed true guard and escaping exception
  must be independently confirmed and match a PCResolve source obligation.
- `observed_fixed_bindings`: bounded `ObservedFixedBinding` records for the
  original captured primitive reaching a fixed formal of an actual bound
  method through one source `**mapping` call. The original call must complete
  normally. Assess validates PCResolve's source call and target parameters,
  the exact call scope, mapping expansion, method binding and source hashes.

Known values accept `str`, `bytes`, `int`, `float`, `bool` and `None`;
`None` is distinct from an unknown value. Names and known-target locations
must be unique. The facts must describe this call and this source version.
The analyzer reads expressions statically rather than executing their values.

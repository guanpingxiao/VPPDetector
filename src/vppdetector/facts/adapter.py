## @package vppdetector.facts.adapter
#  Adapt versioned PCResolve facts independently of either VPP consumer policy.
#
#
#  Check producer capabilities and source freshness, then cache validated root and expanded
#  analyses as read-only snapshots.
#  校验生产者能力和源码有效性，将已验证的根分析及扩展结果保存为只读快照。



import ast
import hashlib
import inspect
import os
from dataclasses import asdict, fields, is_dataclass

from .._records import FrozenRecord
from ..source.discovery import _python_files
from .readonly import readonly


## An unavailable producer or fact contract; consumers retain a boundary.
#
## 生产者或事实契约不可用；消费方保留分析边界。
class ResolutionError(RuntimeError):
    ## Initialize the object state required by the enclosing class
    ## 初始化所属类所需的对象状态
    #
    #  @param message Human-readable explanation of the unavailable fact
    #  @param code Machine-readable analysis boundary code
    #  @return None
    def __init__(self, message, code="flow_analysis_failed"):
        super().__init__(message)
        self.code = code


## Describe the PCResolve fact schema fields supported by the adapter.
## 描述适配器支持的PCResolve事实模式及字段。
class FactCapabilities(FrozenRecord):
    _record_fields = ("schema", "call_fields", "basis")
    basis = "structural_contract"
    __match_args__ = ("schema", "call_fields", "basis")

    ## Initialize a FactCapabilities instance with its declared state.
    ## 使用声明的状态初始化 FactCapabilities 实例。
    #
    #  @param schema Value stored in the `schema` field
    #  @param call_fields Value stored in the `call_fields` field
    #  @param basis Value stored in the `basis` field
    #  @return None
    def __init__(self, schema, call_fields, basis="structural_contract"):
        object.__setattr__(self, "schema", schema)
        object.__setattr__(self, "call_fields", call_fields)
        object.__setattr__(self, "basis", basis)


_CALL_FIELDS = (
    "id",
    "caller",
    "callee_name",
    "lineno",
    "col_offset",
    "end_lineno",
    "end_col_offset",
    "target",
    "target_status",
    "target_candidates",
    "analysis_status",
    "binding_status",
    "binding_issues",
    "argument_sources",
    "argument_flows",
    "parameter_bindings",
    "parameter_flows",
    "return_flows",
    "return_dependencies",
    "result_sources",
    "effects",
    "capture_bindings",
    "receiver_sources",
    "receiver_type_evidence",
    "analysis_contexts",
    "conditional_returns",
    "callable_sources",
)
_CALL_LISTS = (
    "target_candidates",
    "binding_issues",
    "argument_sources",
    "argument_flows",
    "parameter_bindings",
    "parameter_flows",
    "return_flows",
    "return_dependencies",
    "result_sources",
    "effects",
    "capture_bindings",
    "receiver_sources",
    "receiver_type_evidence",
    "analysis_contexts",
    "conditional_returns",
    "callable_sources",
)


## Normalize a filesystem path for stable identity comparisons
## 规范化文件系统路径以便稳定比较身份
#
#  @param path Filesystem path of the source being read or checked
#  @return Absolute, case-normalized path
def _path(path):
    return os.path.normcase(os.path.abspath(path))


## Return the content digest of a source file when it can be read
## 在源码文件可读取时返回其内容摘要
#
#  @param path Filesystem path of the source being read or checked
#  @return SHA-256 hex digest of the file bytes, or None if reading fails
def _digest(path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


## Read once while retaining both byte and flow-text source identities
## 一次读取源码，同时保留字节摘要和flow文本摘要
#
#  @param path Filesystem path of the source being read or checked
#  @return Pair of byte and normalized flow-text SHA-256 digests; unavailable digests are None
def _source_digests(path):
    try:
        raw = path.read_bytes()
    except OSError:
        return None, None

    # Keep the raw and decoded digests separate because producer contracts use both policies.
    # 分别保留原始字节和解码文本的摘要，以匹配生产者的两类校验策略。
    raw_digest = hashlib.sha256(raw).hexdigest()
    try:
        # Match open(..., encoding="utf-8-sig") with universal-newline
        # translation, which is the existing flow digest policy.
        # 按现有flow摘要策略模拟open(..., encoding="utf-8-sig")及通用换行转换。
        text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeError:
        return raw_digest, None
    return raw_digest, hashlib.sha256(text.encode("utf-8")).hexdigest()


## Return the digest under PCResolve flow decoding and newline rules
## 按PCResolve的flow解码及换行规则返回源码摘要
#
#  @param path Filesystem path of the source being read or checked
#  @return Normalized flow-text SHA-256 digest, or None if reading or decoding fails
def _flow_digest(path):
    try:
        with open(path, encoding="utf-8-sig") as stream:
            return hashlib.sha256(stream.read().encode("utf-8")).hexdigest()
    except (OSError, UnicodeError):
        return None


## Keep source-only immutable facts; all domain query state stays outside.
#
## 保留仅基于源码的不可变事实，领域查询状态均位于外部。
class PCResolveAdapter:
    ## Bind one producer analyzer to the selected source index.
    ## 将生产者分析器绑定到选定的源码索引。
    #
    #  @param index Source index used for definitions and imports
    #  @return None
    def __init__(self, index):
        try:
            from pcresolve import FlowAnalyzer, FlowCall
        except ImportError as exc:
            raise ResolutionError("PCResolve value-flow analysis is required") from exc
        options = {}
        if "support_source_protocols" in inspect.signature(FlowAnalyzer).parameters:
            options["support_source_protocols"] = True
        if "target_python_version" in inspect.signature(FlowAnalyzer).parameters:
            options["target_python_version"] = index.source.target_python_version

        # Older PCResolve releases do not expose SourceStore; keep their existing path.
        # 旧版PCResolve没有SourceStore接口时，继续使用原有分析路径。
        if (
            index.source_store is not None
            and "source_store" in inspect.signature(FlowAnalyzer).parameters
        ):
            options["source_store"] = index.source_store
        # PCResolve currently ships untyped producer APIs. Contain that dynamic
        # boundary here; values are schema checked before crossing into VPP.
        # 在适配器中校验动态生产者接口返回的事实结构，再交给 VPP 使用。
        analyzer_factory = FlowAnalyzer
        self._analyzer = analyzer_factory(
            source_files=index.files, import_roots=index.source.import_roots, **options
        )
        self._import_roots = tuple(_path(path) for path in self._analyzer.roots)
        self.capabilities = FactCapabilities(
            "flow-0.2",
            tuple(item.name for item in fields(FlowCall)) if is_dataclass(FlowCall) else (),
        )
        self._index = index

        # A caller-built index may deliberately contain only selected files.
        # Only a full package snapshot can promise detection of added files.
        # 调用方构建的索引可能只包含指定文件；只有完整包快照才能检测新增文件。
        self._full_package = bool(
            not index.is_api_scope
            and tuple(_python_files(index.source.package_root)) == index.files
        )
        self._source_hashes = {}
        self._flow_hashes = {}
        for path in index.files:
            raw_digest, flow_digest = _source_digests(path)
            self._source_hashes[path] = raw_digest
            if flow_digest is not None:
                self._flow_hashes[_path(path)] = flow_digest
        self._analysis_cache = {}
        self._expansion_cache = {}
        self._source_protocol_cache = {}
        self._supporting_hashes = {}

    ## Reject supporting-source changes after a fact snapshot is registered
    ## 在登记事实快照后拒绝支持源码发生变化
    #
    #  @return None
    def _validate_supporting_sources(self):
        if any(_flow_digest(path) != digest for path, digest in self._supporting_hashes.items()):
            raise ValueError("Source protocol content changed; create a new analysis context")

    ## Validate and record source hashes referenced by supporting facts
    ## 校验并登记支持事实引用的源码哈希
    #
    #  @param hashes Source-content hashes supplied by the producer
    #  @return None
    def _register_supporting_sources(self, hashes):
        if not isinstance(hashes, dict) or any(
            not isinstance(path, str)
            or not os.path.isabs(path)
            or not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or _path(path) in self._flow_hashes
            for path, digest in hashes.items()
        ):
            raise ResolutionError(
                "PCResolve supporting source snapshot is malformed",
                "pcresolve_fact_contract_unavailable",
            )
        for path, digest in hashes.items():
            normalized = _path(path)
            if not any(
                os.path.commonpath([normalized, root]) == root
                for root in self._import_roots
                if os.path.splitdrive(normalized)[0] == os.path.splitdrive(root)[0]
            ):
                raise ResolutionError(
                    "PCResolve supporting source is outside supplied import roots",
                    "pcresolve_fact_contract_unavailable",
                )
            if (
                _flow_digest(path) != digest
                or normalized in self._supporting_hashes
                and self._supporting_hashes[normalized] != digest
            ):
                raise ValueError("Source protocol content changed; create a new analysis context")

        # Publish supporting hashes only after every source has been checked.
        # 所有支持文件都通过校验后，才登记它们的摘要。
        self._supporting_hashes.update({_path(path): digest for path, digest in hashes.items()})

    ## Read optional caller facts independently of cached library flow/scan
    ## 读取可选调用方事实，不依赖已缓存的库flow或scan结果
    #
    #  @param callsite Source location and facts for the original call
    #  @return Read-only caller-input fact, or None when the producer does not support it
    #  @exception ResolutionError If the fact contract or supporting source validation fails
    def caller_inputs(self, callsite):
        try:
            from pcresolve import SourceSpan
        except ImportError:
            return None
        span = SourceSpan(
            str(callsite.file_path),
            callsite.lineno,
            callsite.col_offset,
            callsite.end_lineno,
            callsite.end_col_offset,
        )
        operation = getattr(self._analyzer, "caller_inputs", None)
        if not callable(operation):
            return None
        fact = operation(span)
        if not isinstance(fact, dict) or fact.get("schema_version") != "caller-inputs-0.1":
            raise ResolutionError(
                "PCResolve caller-input fact contract is unavailable",
                "pcresolve_fact_contract_unavailable",
            )
        supporting = fact.get("supporting_source_sha256", {})
        if supporting:
            self._register_supporting_sources(supporting)
        return readonly(fact)

    ## Query whether one source class member keeps its indexed binding
    ## 查询源码类的指定成员是否保持索引时的绑定
    #
    #  @param module Source module containing the class
    #  @param qualname Fully qualified source class name
    #  @param member Class member whose binding is queried
    #  @param file_path Optional source file path used to locate the class member
    #  @return Validated PCResolve binding fact, or None when unsupported
    def source_class_member_binding(self, module, qualname, member, file_path):
        operation = getattr(self._analyzer, "source_class_member_binding", None)
        if not callable(operation):
            return None
        fact = operation(module, qualname, member, str(file_path))
        if fact is None:
            return None
        if (
            not isinstance(fact, dict)
            or fact.get("schema_version") != "source-class-member-binding-0.1"
            or fact.get("kind") != "source_class_member_binding"
            or fact.get("basis") != "source_snapshot"
            or fact.get("member") != member
            or fact.get("status") not in ("stable", "may_be_rebound")
            or fact.get("member_kind") not in ("assignment", "definition")
            or not isinstance(fact.get("member_span"), dict)
            or (
                fact.get("member_kind") == "assignment"
                and fact.get("member_expression") is not None
                and not isinstance(fact.get("member_expression"), str)
            )
            or not isinstance(fact.get("source_hashes"), dict)
        ):
            raise ResolutionError(
                "PCResolve class member binding contract is unavailable",
                "pcresolve_fact_contract_unavailable",
            )
        self._register_supporting_sources(fact["source_hashes"])
        return readonly(fact)

    ## Query a source method's return expression for one caught exception
    ## 查询源码方法对指定异常的回退返回表达式
    #
    #  @param module Source module containing the class
    #  @param qualname Fully qualified source class name
    #  @param member Method whose exception branch is queried
    #  @param file_path Exact source file for this class identity
    #  @param exception Exception name handled by the method
    #  @return Validated PCResolve behavior fact, or None when unsupported
    def source_method_exception_fallback(
        self,
        module,
        qualname,
        member,
        file_path,
        exception="RuntimeError",
    ):
        operation = getattr(self._analyzer, "source_method_exception_fallback", None)
        if not callable(operation):
            return None
        fact = operation(module, qualname, member, str(file_path), exception)
        if fact is None:
            return None
        if (
            not isinstance(fact, dict)
            or fact.get("schema_version") != "source-method-exception-fallback-0.1"
            or fact.get("kind") != "source_method_exception_fallback"
            or fact.get("basis") != "source_snapshot"
            or fact.get("status") != "source_bound"
            or fact.get("member") != member
            or fact.get("exception") != exception
            or not isinstance(fact.get("receiver_parameter"), str)
            or not isinstance(fact.get("lookup_member"), str)
            or not isinstance(fact.get("protected_call"), str)
            or not isinstance(fact.get("protected_span"), dict)
            or any(
                type(fact["protected_span"].get(field)) is not int
                for field in ("lineno", "col_offset", "end_lineno", "end_col_offset")
            )
            or not isinstance(fact.get("source_hashes"), dict)
        ):
            raise ResolutionError(
                "PCResolve exception fallback contract is unavailable",
                "pcresolve_fact_contract_unavailable",
            )
        self._register_supporting_sources(fact["source_hashes"])
        return readonly(fact)

    ## Resolve a versioned source protocol fact for an exact library call
    ## 为精确库调用解析带版本的源码协议事实
    #
    #  @param function Indexed source function containing the call
    #  @param node Exact call node from the indexed source snapshot
    #  @return Source protocol fact or None when PCResolve cannot prove it
    def source_call_protocol(self, function, node):
        try:
            from pcresolve import FunctionRef, SourceSpan
        except ImportError:
            return None
        coordinates = (
            node.lineno,
            node.col_offset,
            getattr(node, "end_lineno", None),
            getattr(node, "end_col_offset", None),
        )

        # Use exact callsite coordinates so calls in the same function have separate entries.
        # 用精确的调用点坐标为同一函数内的不同调用建立独立缓存条目。
        query = (function.identity, coordinates)
        if query in self._source_protocol_cache:
            return self._source_protocol_cache[query]
        operation = getattr(self._analyzer, "source_call_protocol", None)
        if not callable(operation):
            return None
        identity = function.identity
        caller = FunctionRef(
            module=identity.module,
            qualname=identity.qualname,
            file_path=str(identity.file_path or ""),
            lineno=identity.lineno or 0,
        )
        span = SourceSpan(
            file_path=str(identity.file_path or ""),
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None) or node.lineno,
            end_col_offset=getattr(node, "end_col_offset", None) or node.col_offset,
        )
        fact = operation(caller, span)
        if fact is None:
            self._source_protocol_cache[query] = None
            return None
        expected_caller = {
            "module": identity.module,
            "qualname": identity.qualname,
            "file_path": str(identity.file_path or ""),
            "lineno": identity.lineno or 0,
        }
        expected_callsite = {
            "file_path": str(identity.file_path or ""),
            "lineno": coordinates[0],
            "col_offset": coordinates[1],
            "end_lineno": coordinates[2],
            "end_col_offset": coordinates[3],
        }
        if (
            not isinstance(fact, dict)
            or fact.get("schema_version") != "source-call-protocol-0.1"
            or fact.get("status") != "source_bound"
            or fact.get("protocol") != "iterability"
            or fact.get("caller") != expected_caller
            or fact.get("callsite") != expected_callsite
            or fact.get("call_syntax") != ast.dump(node, include_attributes=False)
            or not isinstance(fact.get("target"), str)
            or not isinstance(fact.get("fact"), dict)
            or fact["fact"].get("kind") != "source_native_type_iterability_predicate"
            or fact["fact"].get("status") != "requires_native_type_input"
        ):
            raise ResolutionError(
                "PCResolve source protocol fact contract is malformed",
                "pcresolve_fact_contract_unavailable",
            )

        # Register provenance for files outside the primary source snapshot before caching the fact.
        # 缓存事实前，先登记主源码快照之外的文件来源。
        supporting = fact["fact"].get("source_hashes", {})
        external = {}
        for path, digest in supporting.items():
            normalized = _path(path)
            if normalized in self._flow_hashes:
                if self._flow_hashes[normalized] != digest:
                    raise ValueError(
                        "Source protocol content changed; create a new analysis context"
                    )
            else:
                external[path] = digest
        if external:
            self._register_supporting_sources(external)
        self._source_protocol_cache[query] = readonly(fact)
        return self._source_protocol_cache[query]

    ## Validate once per public query, including before a domain cache hit
    ## 每次公开查询都校验源码，包括命中领域缓存前
    #
    #  @return None
    def validate_source(self):
        # Before reuse, validate the source set, file contents and supporting sources.
        # 复用分析事实前同时检查源码集合、文件内容和额外支持源码
        if (
            self._full_package
            and tuple(_python_files(self._index.source.package_root)) != self._index.files
        ):
            raise ValueError("Source files changed; create a new analysis context")
        if any(_digest(path) != digest for path, digest in self._source_hashes.items()):
            raise ValueError("Source content changed; create a new analysis context")
        self._validate_supporting_sources()

    ## Check PCResolve result fields, schema, scope and source hashes
    ## 校验PCResolve结果字段、模式、作用域及源码哈希
    #
    #  @param analysis PCResolve analysis result being validated or consumed
    #  @return None
    def _validate(self, analysis):
        missing = [
            name
            for name in ("entry", "inputs", "functions", "calls", "boundaries")
            if not hasattr(analysis, name)
        ]
        if missing or getattr(analysis, "schema_version", None) != self.capabilities.schema:
            raise ResolutionError(
                "PCResolve fact contract unavailable: schema or root fields",
                "pcresolve_fact_contract_unavailable",
            )
        if (
            not isinstance(analysis.inputs, dict)
            or not all(
                isinstance(getattr(analysis, name), list)
                for name in ("functions", "calls", "boundaries")
            )
            or not hasattr(analysis.entry, "file_path")
            or not all(isinstance(item, dict) for item in analysis.functions + analysis.boundaries)
        ):
            raise ResolutionError(
                "PCResolve fact contract unavailable: root field types",
                "pcresolve_fact_contract_unavailable",
            )
        for call in analysis.calls:
            caller = getattr(call, "caller", None)
            absent = [name for name in _CALL_FIELDS if not hasattr(call, name)]
            if absent or not is_dataclass(call):
                raise ResolutionError(
                    "PCResolve fact contract unavailable: call fields " + ", ".join(absent),
                    "pcresolve_fact_contract_unavailable",
                )
            if not all(
                isinstance(getattr(call, name), list) for name in _CALL_LISTS
            ) or not hasattr(caller, "file_path"):
                raise ResolutionError(
                    "PCResolve fact contract unavailable: call field types",
                    "pcresolve_fact_contract_unavailable",
                )

        # A structurally valid result must still refer to the same indexed files and import roots.
        # 结构有效的结果也必须对应同一组索引文件及导入根。
        inputs = analysis.inputs
        sources = inputs.get("source_files")
        hashes = inputs.get("sha256")
        roots = inputs.get("import_roots")
        if (
            not isinstance(sources, list)
            or not isinstance(hashes, dict)
            or not isinstance(roots, list)
            or not all(isinstance(path, str) for path in sources + roots + list(hashes))
            or {_path(path) for path in sources} != {_path(p) for p in self._index.files}
            or tuple(_path(path) for path in roots) != self._import_roots
            or _path(analysis.entry.file_path) not in {_path(p) for p in hashes}
            or any(self._flow_hashes.get(_path(path)) != digest for path, digest in hashes.items())
        ):
            raise ResolutionError(
                "PCResolve fact contract unavailable: source snapshot mismatch",
                "pcresolve_fact_contract_unavailable",
            )
        self._register_supporting_sources(inputs.get("supporting_source_sha256", {}))

    ## Analyze one function and validate the returned PCResolve facts
    ## 分析指定函数并校验返回的PCResolve事实
    #
    #  @param function Indexed source function under analysis
    #  @param max_depth Maximum number of forwarding steps to analyze
    #  @param conditional_source_state Whether to request conditional source-state facts
    #  @return Validated, read-only analysis for the indexed function
    #  @exception ResolutionError If source validation or producer analysis fails
    def analyze(
        self,
        function,
        max_depth=1,
        *,
        conditional_source_state=False,
    ):
        from pcresolve import FunctionRef

        self._validate_supporting_sources()
        key = (
            (function, max_depth, "conditional_source_state")
            if conditional_source_state
            else (function, max_depth)
        )
        if key not in self._analysis_cache:
            entry = FunctionRef(
                module=function.module,
                qualname=function.qualname,
                file_path=str(function.file_path or ""),
                lineno=function.lineno or 0,
            )
            try:
                if conditional_source_state:
                    result = self._analyzer.analyze(
                        entry, max_depth=max_depth, conditional_source_state=True
                    )
                else:
                    result = self._analyzer.analyze(entry, max_depth=max_depth)
            except (KeyError, RuntimeError, ValueError, TypeError) as exc:
                raise ResolutionError(str(exc)) from exc
            self._validate(result)
            if (
                conditional_source_state
                and result.inputs.get("conditional_source_state") is not True
            ):
                raise ResolutionError("PCResolve conditional source-state facts are unavailable")
            self._analysis_cache[key] = readonly(result)
        self._analysis_cache[key] = readonly(self._analysis_cache[key])
        return self._analysis_cache[key]

    ## Expand one call edge and validate its isolated context when requested
    ## 扩展指定调用边，并在需要时校验隔离上下文
    #
    #  @param analysis PCResolve analysis result being validated or consumed
    #  @param call_id Identifier of the producer call edge
    #  @param isolate Whether to analyze the selected incoming call in isolation
    #  @param preserve_lineage Whether to retain lineage in an isolated expansion
    #  @return Validated, read-only expanded analysis
    #  @exception ValueError If the options are not bool or lineage is requested without isolation
    #  @exception ResolutionError If source validation or expansion fails
    def expand(
        self,
        analysis,
        call_id,
        *,
        isolate=False,
        preserve_lineage=False,
    ):
        if type(isolate) is not bool or type(preserve_lineage) is not bool:
            raise ValueError("Expansion isolation options must be bool")
        if preserve_lineage and not isolate:
            raise ValueError("preserve_lineage requires isolate=True")
        self._validate_supporting_sources()

        # Isolation and lineage change the expansion context and need separate cache keys.
        # 隔离和来源链影响展开上下文，须纳入缓存键。
        key = (
            (id(analysis), call_id, "isolated", "lineage")
            if preserve_lineage
            else (id(analysis), call_id, "isolated")
            if isolate
            else (id(analysis), call_id)
        )
        if key not in self._expansion_cache:
            self._validate(analysis)
            try:
                if isolate:
                    result = self._analyzer.expand(
                        analysis,
                        call_id,
                        additional_depth=1,
                        isolate=True,
                        preserve_lineage=preserve_lineage,
                    )
                else:
                    result = self._analyzer.expand(analysis, call_id, additional_depth=1)
            except (KeyError, RuntimeError, StopIteration, ValueError, TypeError) as exc:
                raise ResolutionError(str(exc)) from exc
            self._validate(result)
            if isolate:
                edge = next(call for call in analysis.calls if call.id == call_id)
                marker = result.inputs.get("expansion_context", {})
                if (
                    not isinstance(marker, dict)
                    or marker.get("incoming_call_id") != call_id
                    or marker.get("caller") != asdict(edge.caller)
                    or edge.target is None
                    or marker.get("target") != asdict(edge.target)
                    or result.entry != edge.target
                    or not isinstance(marker.get("parameter_facts"), dict)
                ):
                    raise ResolutionError("PCResolve isolated incoming context is unavailable")
            self._expansion_cache[key] = analysis, readonly(result)
        return self._expansion_cache[key][1]

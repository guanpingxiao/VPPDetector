## @package vppdetector.assess.proofs._static_attribute_retention
#  Consume source proofs for fresh-constructor attribute retention.
#
#
#  Trace a selected constructor input to supported attribute storage on a fresh receiver.
#  将选定构造器实参追踪到新建接收者上的受支持属性存储。



import ast
from pathlib import Path

from ...facts.calls import identity_from_target
from ...facts.creation import source_constructor_entry_binding


## Find the source method node, reusing a compatible syntax query when available
## 查找源码方法节点，并在可用时复用兼容的语法查询
#
#  @param path Filesystem path of the source being read or checked
#  @param identity Source-level identity used for lookup
#  @param source_queries Optional reusable source syntax query service
#  @return Unique method AST node, or None if the source or method is unavailable
def _method_node(
    path,
    identity,
    source_queries=None,
):
    if source_queries is not None:
        return source_queries.method(path, identity)
    try:
        with open(path, encoding="utf-8-sig") as stream:
            tree = ast.parse(stream.read(), filename=path)
    except (OSError, SyntaxError, UnicodeError):
        return None
    matches = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == identity.qualname.rsplit(".", 1)[-1]
        and node.lineno == identity.lineno
    ]
    return matches[0] if len(matches) == 1 else None


## Check whether an attribute access is rooted at the selected receiver
## 检查属性访问是否以选定接收者为根
#
#  @param node Attribute expression AST to match against the receiver
#  @param receiver Name of the receiver variable
#  @param attribute Attribute name being resolved
#  @return Whether the node directly accesses the named receiver attribute
def _attribute_path(node, receiver, attribute):
    return (
        isinstance(node, ast.Attribute)
        and node.attr == attribute
        and isinstance(node.value, ast.Name)
        and node.value.id == receiver
    )


## Reject a retention claim if checked source methods can invalidate its field
## 若已检查源码方法可修改字段，则拒绝属性保留结论
#
#  @param analysis PCResolve analysis result being validated or consumed
#  @param checked Source method identities to inspect for later mutations
#  @param receiver Name of the receiver variable
#  @param attribute Attribute name being resolved
#  @param store_line Source line of the original constructor store
#  @param source_queries Optional reusable source syntax query service
#  @return Whether a later mutation or uninspectable method prevents the proof
def _later_mutation_is_possible(
    analysis,
    checked,
    receiver,
    attribute,
    store_line,
    source_queries=None,
):
    for target in checked:
        if target.file_path is None:
            return True
        method = _method_node(target.file_path, target, source_queries)
        if method is None:
            return True
        pending = [method]
        while pending:
            node = pending.pop()
            if (
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Lambda)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Attribute)
                and isinstance(node.targets[0].value, ast.Name)
                and node.targets[0].value.id == receiver
            ):
                # PCResolve rules out calls or escapes of the stored callback during construction.
                # Check the assignment target and eagerly evaluated defaults, but defer the body.
                # PCResolve 已排除构造期间调用或传出该回调的情况。
                # 仍检查赋值目标和立即求值的默认参数，跳过延迟执行的函数体。
                pending.extend((node.targets[0], node.value.args))
            else:
                pending.extend(ast.iter_child_nodes(node))

            if (
                target.qualname.endswith(".__init__")
                and getattr(node, "lineno", store_line + 1) <= store_line
            ):
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(
                    _attribute_path(item, receiver, attribute)
                    for target_node in targets
                    for item in ast.walk(target_node)
                ):
                    return True
            if isinstance(node, ast.Delete) and any(
                _attribute_path(item, receiver, attribute)
                for target_node in node.targets
                for item in ast.walk(target_node)
            ):
                return True
            if isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and _attribute_path(node.func.value, receiver, attribute)
                    and node.func.attr
                    in {
                        "clear",
                        "pop",
                        "popitem",
                        "update",
                        "setdefault",
                        "__setitem__",
                        "__delitem__",
                    }
                ):
                    return True
                if any(
                    _attribute_path(item, receiver, attribute)
                    for argument in [*node.args, *(kw.value for kw in node.keywords)]
                    for item in ast.walk(argument)
                ):
                    return True
    return False


## Match a scalar or unchanged keyword-capture store to a source witness
## 将标量或未变更的关键字捕获存储匹配到源码见证
#
#  @param analysis PCResolve analysis result being validated or consumed
#  @param function Indexed source function under analysis
#  @param statement Constructor assignment statement to match against the witness
#  @param destination Attribute AST node receiving the stored value
#  @param mapping_capture Optional keyword-capture parameter whose storage is checked
#  @param source_queries Optional reusable source syntax query service
#  @return Validated retention fact, or None when a required condition is unproven
def retained_store(
    analysis,
    function,
    statement,
    destination,
    mapping_capture=None,
    source_queries=None,
):
    if function.query_class is None or not isinstance(destination, ast.Attribute):
        return None
    binding = source_constructor_entry_binding(analysis, function.query_class)
    if binding is None or binding.get("phase") != "__init__":
        return None
    receiver = binding["implicit_binding"]["parameter"]
    if not isinstance(destination.value, ast.Name) or destination.value.id != receiver:
        return None
    stores = binding.get("retained_instance_attribute_stores", ())
    if not isinstance(stores, (list, tuple)) or len(stores) > 1000:
        return None
    matching = [
        fact
        for fact in stores
        if isinstance(fact, dict) and fact.get("attribute") == destination.attr
    ]
    if len(matching) != 1:
        return None
    fact = matching[0]
    if mapping_capture is not None and (
        mapping_capture != function.signature.kwarg
        or fact.get("capture_mapping_parameter") != mapping_capture
    ):
        return None
    witness = fact.get("store_evidence")
    hashes = fact.get("source_hashes")
    checked = fact.get("checked_methods")
    assumptions = fact.get("assumptions")
    if (
        fact.get("kind") != "retained_instance_attribute_store"
        or fact.get("status") != "source_bound"
        or fact.get("basis") != "source_snapshot"
        or fact.get("store_protocol") != "ordinary_instance_dict"
        or fact.get("retention_scope") != "normal_constructor_return_after_store"
        or fact.get("runtime_store_confirmed") is not False
        or fact.get("function") != binding["target"]
        or fact.get("receiver_class") != binding["receiver_class"]
        or fact.get("receiver") != receiver
        or destination.attr.startswith("__")
        or not isinstance(witness, dict)
        or not isinstance(hashes, dict)
        or not hashes
        or not isinstance(checked, (list, tuple))
        or not 1 <= len(checked) <= 1000
        or not isinstance(assumptions, (list, tuple))
        or not all(isinstance(item, str) for item in assumptions)
        or not set(binding["assumptions"]).issubset(assumptions)
        or "no_external_frame_introspection" not in assumptions
    ):
        return None
    try:
        methods = [identity_from_target(item) for item in checked]
        if (
            any(item is None for item in methods)
            or len(set(methods)) != len(methods)
            or function.identity not in methods
            or any(str(item.file_path) not in hashes for item in methods)
            or not set(binding["source_hashes"]).issubset(hashes)
            or any(
                not isinstance(path, str)
                or not isinstance(digest, str)
                or analysis.inputs["sha256"].get(path) != digest
                for path, digest in hashes.items()
            )
            or Path(witness.get("file_path", "")) != function.identity.file_path
            or any(
                witness.get(key) != getattr(statement, key)
                for key in ("lineno", "col_offset", "end_lineno", "end_col_offset")
            )
        ):
            return None
    except (AttributeError, KeyError, TypeError, ValueError):
        return None

    # The original store is usable only while later constructor calls preserve it.
    # 仅当后续构造器调用保留该写入时，原写入才能作为证据。
    if _later_mutation_is_possible(
        analysis, methods, receiver, destination.attr, statement.lineno, source_queries
    ):
        return None
    return fact

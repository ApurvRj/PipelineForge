"""Deterministic YAML-to-graph parser for GitHub Actions and Harness pipelines.

Parses generated or user-edited YAML directly via PyYAML's AST (`compose`) so every
node carries exact 1-indexed `start_line` and `end_line` spans — never asks an LLM
and never guesses line numbers with regexes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

import yaml

from app.models import Target

MAX_GRAPH_YAML_BYTES = 128 * 1024

_DOCKER_BUILD_RE = re.compile(r"\bdocker\s+build(?:x\s+build)?\b.*?(?:-t|--tag)\s+([^\s]+)", re.IGNORECASE)
_DOCKER_PUSH_RE = re.compile(r"\bdocker\s+push\s+([^\s]+)", re.IGNORECASE)
_TEST_CMD_RE = re.compile(
    r"\b(pytest|npm\s+test|pnpm\s+test|yarn\s+test|jest|vitest|mocha|mvnw?\s+test|gradlew?\s+test|go\s+test)\b",
    re.IGNORECASE,
)
_BUILD_CMD_RE = re.compile(
    r"\b(npm\s+run\s+build|pnpm\s+run\s+build|yarn\s+build|mvnw?\s+(?:clean\s+)?package|gradlew?\s+assemble|go\s+build)\b",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"(placeholder|configure\s+deployment|deploy_token|<your-|changeme|todo:)",
    re.IGNORECASE,
)
_APPROVAL_STEP_TYPES = frozenset(
    {"Approval", "HarnessApproval", "JiraApproval", "ServiceNowApproval", "CustomApproval"}
)
_DOCKER_PUSH_STEP_TYPES = frozenset(
    {
        "BuildAndPushDockerRegistry",
        "BuildAndPushECR",
        "BuildAndPushGCR",
        "BuildAndPushACR",
        "BuildAndPushGAR",
    }
)
_KNOWN_HARNESS_STEP_TYPES = (
    _APPROVAL_STEP_TYPES
    | _DOCKER_PUSH_STEP_TYPES
    | frozenset({"Run", "ShellScript", "Background", "Plugin", "Action", "UploadArtifact", "DownloadArtifact"})
)


@dataclass
class Span:
    start_line: int
    end_line: int


@dataclass
class AstValue:
    value: Any
    span: Span
    children: dict[str, "AstValue"] = field(default_factory=dict)
    items: list["AstValue"] = field(default_factory=list)


def _node_span(node: yaml.Node) -> Span:
    start = int(node.start_mark.line) + 1
    end = int(node.end_mark.line)
    # PyYAML puts end_mark on the line after a block scalar/mapping sometimes.
    if node.end_mark.column == 0 and end > start:
        return Span(start_line=start, end_line=end)
    return Span(start_line=start, end_line=max(start, end + 1))


def _ast_from_node(node: yaml.Node) -> AstValue:
    span = _node_span(node)
    if isinstance(node, yaml.MappingNode):
        children: dict[str, AstValue] = {}
        plain: dict[str, Any] = {}
        for k_node, v_node in node.value:
            key_raw = yaml.SafeLoader.construct_scalar(yaml.SafeLoader(""), k_node) if isinstance(k_node, yaml.ScalarNode) else str(k_node.value)
            key = str(key_raw)
            if key in children:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    k_node.start_mark,
                )
            child = _ast_from_node(v_node)
            children[key] = child
            plain[key] = child.value
        return AstValue(value=plain, span=span, children=children)
    if isinstance(node, yaml.SequenceNode):
        items = [_ast_from_node(item) for item in node.value]
        return AstValue(value=[item.value for item in items], span=span, items=items)
    if isinstance(node, yaml.ScalarNode):
        loader = yaml.SafeLoader("")
        try:
            scalar = loader.construct_object(node)
        except Exception:
            scalar = node.value
        return AstValue(value=scalar, span=span)
    return AstValue(value=None, span=span)


def _parse_yaml_ast(yaml_text: str) -> AstValue:
    if not yaml_text or not yaml_text.strip():
        raise ValueError("Pipeline YAML is empty.")
    if len(yaml_text.encode("utf-8")) > MAX_GRAPH_YAML_BYTES:
        raise ValueError("Pipeline YAML exceeds maximum size for flow parsing.")
    if yaml_text.count("&") > 20 or yaml_text.count("*") > 30:
        raise ValueError("YAML contains too many anchors or aliases to parse safely.")

    raw_root = yaml.compose(yaml_text, Loader=yaml.SafeLoader)
    if raw_root is None:
        raise ValueError("Pipeline YAML is empty.")
    ast = _ast_from_node(raw_root)
    if not isinstance(ast.value, dict):
        raise ValueError("Pipeline YAML root must be a mapping.")
    return ast


def _make_node(
    *,
    node_id: str,
    kind: str,
    label: str,
    sublabel: str = "",
    span: Span,
    parent_id: str | None = None,
    is_artifact: bool = False,
    needs_input: bool = False,
    fact_key: str | None = None,
    source_type: str = "yaml",
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "id": node_id,
        "kind": kind,
        "label": label,
        "sublabel": sublabel,
        "start_line": span.start_line,
        "end_line": span.end_line,
        "parent_id": parent_id,
        "is_artifact": is_artifact,
        "needs_input": needs_input,
        "fact_key": fact_key,
        "source_type": source_type,
        "meta": meta or {},
    }


def _make_edge(
    source: str,
    target: str,
    *,
    label: str = "",
    kind: str = "flow",
) -> dict[str, Any]:
    return {
        "id": f"{source}->{target}:{kind}",
        "source": source,
        "target": target,
        "label": label,
        "kind": kind,
    }


def _extract_registry(image_ref: str) -> str:
    first = image_ref.split("/", 1)[0]
    if "/" in image_ref and ("." in first or ":" in first or first == "localhost"):
        return first
    return "docker.io"


def _normalize_span_end(lines: list[str], start_line: int, end_line: int) -> Span:
    total = max(1, len(lines))
    s = max(1, min(start_line, total))
    e = max(s, min(end_line, total))
    while e > s and not lines[e - 1].strip():
        e -= 1
    return Span(start_line=s, end_line=e)


def parse_pipeline_graph(pipeline_yaml: str, target: Target) -> dict[str, Any]:
    """Parse GitHub Actions or Harness YAML into a single normalized graph dict."""
    try:
        ast = _parse_yaml_ast(pipeline_yaml)
    except (ValueError, yaml.YAMLError) as exc:
        return {
            "ok": False,
            "target": target.value,
            "error": str(exc) if isinstance(exc, ValueError) else f"Invalid YAML syntax: {exc.__class__.__name__}.",
            "trigger": None,
            "nodes": [],
            "edges": [],
            "unmapped": [],
        }

    lines = pipeline_yaml.splitlines()
    if target == Target.HARNESS:
        graph = _parse_harness(ast, lines)
    else:
        graph = _parse_github_actions(ast, lines)

    graph["ok"] = True
    graph["target"] = target.value
    graph["error"] = None
    return graph


def _parse_github_actions(ast: AstValue, lines: list[str]) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []

    # Trigger node from `on:` (PyYAML parses bare `on` as boolean True -> key "True").
    on_node = ast.children.get("on") or ast.children.get("True")
    if on_node is None:
        return {
            "ok": False,
            "error": "GitHub Actions YAML is missing an 'on:' trigger.",
            "trigger": None,
            "nodes": [],
            "edges": [],
            "unmapped": [],
        }

    if isinstance(on_node.value, str):
        events = [on_node.value]
    elif isinstance(on_node.value, list):
        events = [str(e) for e in on_node.value]
    elif isinstance(on_node.value, dict):
        events = [str(k) for k in on_node.value.keys()]
    else:
        events = ["event"]

    trigger_span = _normalize_span_end(lines, on_node.span.start_line, on_node.span.end_line)
    trigger = _make_node(
        node_id="trigger",
        kind="trigger",
        label=", ".join(events) if events else "trigger",
        sublabel="Workflow trigger",
        span=trigger_span,
        source_type="yaml_trigger",
        meta={"events": events},
    )
    nodes.append(trigger)

    jobs_ast = ast.children.get("jobs")
    if jobs_ast is None or not isinstance(jobs_ast.value, dict) or not jobs_ast.children:
        return {
            "ok": False,
            "error": "GitHub Actions YAML must define at least one job under 'jobs:'.",
            "trigger": trigger,
            "nodes": nodes,
            "edges": edges,
            "unmapped": unmapped,
        }

    uploaded_artifacts: dict[str, str] = {}  # artifact name -> node_id
    job_ids = set(jobs_ast.children.keys())

    # First pass: create exact 1:1 job nodes.
    job_meta: dict[str, AstValue] = {}
    for job_name, job_ast in jobs_ast.children.items():
        if not isinstance(job_ast.value, dict):
            unmapped_id = f"unmapped:job:{job_name}"
            nodes.append(
                _make_node(
                    node_id=unmapped_id,
                    kind="unmapped",
                    label=f"unmapped: {job_name}",
                    sublabel="Job is not a mapping",
                    span=_normalize_span_end(lines, job_ast.span.start_line, job_ast.span.end_line),
                    source_type="yaml_unmapped",
                )
            )
            unmapped.append({"id": unmapped_id, "reason": f"Job '{job_name}' is not a valid mapping."})
            continue

        job_id = f"job:{job_name}"
        job_meta[job_name] = job_ast
        runs_on = job_ast.value.get("runs-on")
        sublabel = (
            str(runs_on)
            if isinstance(runs_on, str)
            else f"uses: {job_ast.value['uses']}"
            if isinstance(job_ast.value.get("uses"), str)
            else ""
        )
        job_span = _normalize_span_end(lines, job_ast.span.start_line, job_ast.span.end_line)
        nodes.append(
            _make_node(
                node_id=job_id,
                kind="job",
                label=str(job_ast.value.get("name") or job_name),
                sublabel=sublabel,
                span=job_span,
                fact_key="build_tool" if job_name == "build" else None,
                source_type="yaml_job",
                meta={
                    "job_key": job_name,
                    "runs_on": runs_on,
                    "if": job_ast.value.get("if"),
                },
            )
        )

    # Second pass: needs: edges, environments/gates, and steps/artifacts inside each job.
    for job_name, job_ast in job_meta.items():
        job_id = f"job:{job_name}"
        if_cond = str(job_ast.value.get("if") or "").strip()
        needs_raw = job_ast.value.get("needs")
        needs_list = (
            [str(needs_raw)]
            if isinstance(needs_raw, str)
            else [str(n) for n in needs_raw]
            if isinstance(needs_raw, list)
            else []
        )

        if needs_list:
            for dep in needs_list:
                if dep in job_ids:
                    edges.append(_make_edge(f"job:{dep}", job_id, label=if_cond, kind="flow"))
        else:
            edges.append(_make_edge("trigger", job_id, label=if_cond, kind="flow"))

        # Reusable workflow call (`jobs.<id>.uses`) cannot expand external file -> mark unmapped.
        if isinstance(job_ast.value.get("uses"), str) and "steps" not in job_ast.children:
            unmapped_id = f"unmapped:{job_name}:uses"
            nodes.append(
                _make_node(
                    node_id=unmapped_id,
                    kind="unmapped",
                    label="unmapped step",
                    sublabel=f"reusable: {job_ast.value['uses']}",
                    span=_normalize_span_end(lines, job_ast.span.start_line, job_ast.span.end_line),
                    parent_id=job_id,
                    source_type="yaml_unmapped",
                    meta={"reason": "External reusable workflow call is not expanded."},
                )
            )
            edges.append(_make_edge(job_id, unmapped_id, kind="flow"))
            unmapped.append({"id": unmapped_id, "reason": f"Reusable workflow '{job_ast.value['uses']}' in job '{job_name}'."})

        # Environment protection gate + deploy target node.
        env_ast = job_ast.children.get("environment")
        env_node_id: str | None = None
        if env_ast is not None:
            env_name = (
                env_ast.value
                if isinstance(env_ast.value, str)
                else str(env_ast.value.get("name", "environment"))
                if isinstance(env_ast.value, dict)
                else "environment"
            )
            env_span = _normalize_span_end(lines, env_ast.span.start_line, env_ast.span.end_line)
            gate_id = f"gate:{job_name}:{env_name}"
            env_node_id = f"env:{job_name}:{env_name}"
            nodes.append(
                _make_node(
                    node_id=gate_id,
                    kind="gate",
                    label=f"gate: {env_name}",
                    sublabel="Environment approval",
                    span=env_span,
                    parent_id=job_id,
                    source_type="yaml_env",
                )
            )
            nodes.append(
                _make_node(
                    node_id=env_node_id,
                    kind="environment",
                    label=env_name,
                    sublabel="needs your input" if _is_deploy_placeholder(job_ast.value) else "Deploy target",
                    span=env_span,
                    parent_id=job_id,
                    needs_input=_is_deploy_placeholder(job_ast.value),
                    source_type="yaml_env",
                )
            )
            edges.append(_make_edge(job_id, gate_id, label="protect", kind="flow"))
            edges.append(_make_edge(gate_id, env_node_id, label="deploy", kind="flow"))

        # Steps inside the job.
        steps_ast = job_ast.children.get("steps")
        if steps_ast is None or not steps_ast.items:
            continue

        prev_step_id = job_id
        for idx, step_ast in enumerate(steps_ast.items, start=1):
            if not isinstance(step_ast.value, dict):
                unmapped_id = f"unmapped:{job_name}:{idx}"
                nodes.append(
                    _make_node(
                        node_id=unmapped_id,
                        kind="unmapped",
                        label="unmapped step",
                        sublabel=f"Step {idx} is not a mapping",
                        span=_normalize_span_end(lines, step_ast.span.start_line, step_ast.span.end_line),
                        parent_id=job_id,
                        source_type="yaml_unmapped",
                    )
                )
                edges.append(_make_edge(prev_step_id, unmapped_id, kind="flow"))
                unmapped.append({"id": unmapped_id, "reason": f"Job '{job_name}' step {idx} is not a mapping."})
                prev_step_id = unmapped_id
                continue

            step_val = step_ast.value
            uses = str(step_val.get("uses") or "")
            run_cmd = str(step_val.get("run") or "")
            step_if = str(step_val.get("if") or "").strip()
            step_name = str(step_val.get("name") or _infer_gha_step_label(uses, run_cmd, idx))
            step_span = _normalize_span_end(lines, step_ast.span.start_line, step_ast.span.end_line)
            step_id = f"step:{job_name}:{idx}"

            if not uses and not run_cmd:
                unmapped_id = f"unmapped:{job_name}:{idx}"
                nodes.append(
                    _make_node(
                        node_id=unmapped_id,
                        kind="unmapped",
                        label="unmapped step",
                        sublabel=step_name,
                        span=step_span,
                        parent_id=job_id,
                        source_type="yaml_unmapped",
                        meta={"reason": "Step has neither 'uses' nor 'run'."},
                    )
                )
                edges.append(_make_edge(prev_step_id, unmapped_id, label=step_if, kind="flow"))
                unmapped.append({"id": unmapped_id, "reason": f"Job '{job_name}' step {idx} missing uses/run."})
                prev_step_id = unmapped_id
                continue

            needs_input = bool(_PLACEHOLDER_RE.search(f"{step_name} {run_cmd}"))
            fact_key = _infer_gha_fact_key(uses, run_cmd)
            sublabel = uses if uses else (run_cmd.splitlines()[0][:44] if run_cmd else "")
            if needs_input:
                sublabel = "needs your input"

            nodes.append(
                _make_node(
                    node_id=step_id,
                    kind="step",
                    label=step_name,
                    sublabel=sublabel,
                    span=step_span,
                    parent_id=job_id,
                    needs_input=needs_input,
                    fact_key=fact_key,
                    source_type="yaml_step",
                    meta={"uses": uses, "run": run_cmd, "if": step_if},
                )
            )
            edges.append(_make_edge(prev_step_id, step_id, label=step_if, kind="flow"))
            prev_step_id = step_id

            # Artifacts, source code, caches, Docker images, registries & test reports.
            with_cfg = step_val.get("with") if isinstance(step_val.get("with"), dict) else {}

            if uses.startswith("actions/checkout@"):
                art_id = f"artifact:source:{job_name}:{idx}"
                nodes.append(
                    _make_node(
                        node_id=art_id,
                        kind="artifact",
                        label="Source code",
                        sublabel="Checked out repo",
                        span=step_span,
                        parent_id=job_id,
                        is_artifact=True,
                        fact_key="language",
                        source_type="yaml_artifact",
                    )
                )
                edges.append(_make_edge(step_id, art_id, label="checkout", kind="artifact"))

            elif (uses.startswith("actions/setup-") and with_cfg.get("cache")) or uses.startswith("actions/cache@"):
                cache_name = str(with_cfg.get("cache") or with_cfg.get("path") or "deps cache")
                cache_id = f"artifact:cache:{job_name}:{idx}"
                nodes.append(
                    _make_node(
                        node_id=cache_id,
                        kind="artifact",
                        label=f"Cache: {cache_name[:22]}",
                        sublabel="Dependency cache",
                        span=step_span,
                        parent_id=job_id,
                        is_artifact=True,
                        fact_key="lockfile" if "npm" in cache_name or "pnpm" in cache_name or "yarn" in cache_name else "build_tool",
                        source_type="yaml_artifact",
                    )
                )
                edges.append(_make_edge(step_id, cache_id, label="cache", kind="artifact"))

            elif uses.startswith("actions/upload-artifact@"):
                art_name = str(with_cfg.get("name") or "build-output")
                art_path = str(with_cfg.get("path") or "")
                art_id = f"artifact:upload:{job_name}:{idx}"
                uploaded_artifacts[art_name] = art_id
                nodes.append(
                    _make_node(
                        node_id=art_id,
                        kind="artifact",
                        label=art_name[:28],
                        sublabel=f"Artifact ({art_path[:24]})" if art_path else "Uploaded artifact",
                        span=step_span,
                        parent_id=job_id,
                        is_artifact=True,
                        source_type="yaml_artifact",
                    )
                )
                edges.append(_make_edge(step_id, art_id, label="upload", kind="artifact"))

            elif uses.startswith("actions/download-artifact@"):
                art_name = str(with_cfg.get("name") or "build-output")
                if art_name in uploaded_artifacts:
                    edges.append(_make_edge(uploaded_artifacts[art_name], step_id, label="download", kind="artifact"))
                else:
                    art_id = f"artifact:download:{job_name}:{idx}"
                    nodes.append(
                        _make_node(
                            node_id=art_id,
                            kind="artifact",
                            label=art_name[:28],
                            sublabel="Downloaded artifact",
                            span=step_span,
                            parent_id=job_id,
                            is_artifact=True,
                            source_type="yaml_artifact",
                        )
                    )
                    edges.append(_make_edge(art_id, step_id, label="download", kind="artifact"))

            elif uses.startswith("docker/build-push-action@"):
                tags = str(with_cfg.get("tags") or "container-image").splitlines()[0]
                img_id = f"artifact:image:{job_name}:{idx}"
                nodes.append(
                    _make_node(
                        node_id=img_id,
                        kind="artifact",
                        label="Docker image",
                        sublabel=tags[:30],
                        span=step_span,
                        parent_id=job_id,
                        is_artifact=True,
                        fact_key="dockerfile",
                        source_type="yaml_artifact",
                    )
                )
                edges.append(_make_edge(step_id, img_id, label="build image", kind="artifact"))
                if with_cfg.get("push") in (True, "true", "True"):
                    reg_host = _extract_registry(tags)
                    reg_id = f"registry:{job_name}:{idx}"
                    nodes.append(
                        _make_node(
                            node_id=reg_id,
                            kind="registry",
                            label=reg_host,
                            sublabel="Container registry",
                            span=step_span,
                            parent_id=job_id,
                            is_artifact=True,
                            fact_key="dockerfile",
                            source_type="yaml_artifact",
                        )
                    )
                    edges.append(_make_edge(img_id, reg_id, label="push", kind="artifact"))

            elif run_cmd:
                build_match = _DOCKER_BUILD_RE.search(run_cmd)
                push_match = _DOCKER_PUSH_RE.search(run_cmd)
                last_img_id: str | None = None
                if build_match:
                    tag = build_match.group(1)
                    last_img_id = f"artifact:image:{job_name}:{idx}"
                    nodes.append(
                        _make_node(
                            node_id=last_img_id,
                            kind="artifact",
                            label="Docker image",
                            sublabel=tag[:30],
                            span=step_span,
                            parent_id=job_id,
                            is_artifact=True,
                            fact_key="dockerfile",
                            source_type="yaml_artifact",
                        )
                    )
                    edges.append(_make_edge(step_id, last_img_id, label="docker build", kind="artifact"))
                if push_match:
                    ref = push_match.group(1)
                    reg_id = f"registry:{job_name}:{idx}"
                    nodes.append(
                        _make_node(
                            node_id=reg_id,
                            kind="registry",
                            label=_extract_registry(ref),
                            sublabel="Container registry",
                            span=step_span,
                            parent_id=job_id,
                            is_artifact=True,
                            fact_key="dockerfile",
                            source_type="yaml_artifact",
                        )
                    )
                    edges.append(_make_edge(last_img_id or step_id, reg_id, label="push", kind="artifact"))
                elif _TEST_CMD_RE.search(run_cmd):
                    rpt_id = f"artifact:report:{job_name}:{idx}"
                    nodes.append(
                        _make_node(
                            node_id=rpt_id,
                            kind="artifact",
                            label="Test report",
                            sublabel="Test run output",
                            span=step_span,
                            parent_id=job_id,
                            is_artifact=True,
                            fact_key="test_framework",
                            source_type="yaml_artifact",
                        )
                    )
                    edges.append(_make_edge(step_id, rpt_id, label="produces", kind="artifact"))
                elif _BUILD_CMD_RE.search(run_cmd):
                    out_id = f"artifact:build:{job_name}:{idx}"
                    nodes.append(
                        _make_node(
                            node_id=out_id,
                            kind="artifact",
                            label="Build output",
                            sublabel="Compiled package",
                            span=step_span,
                            parent_id=job_id,
                            is_artifact=True,
                            fact_key="build_tool",
                            source_type="yaml_artifact",
                        )
                    )
                    edges.append(_make_edge(step_id, out_id, label="produces", kind="artifact"))

    return {
        "trigger": trigger,
        "nodes": nodes,
        "edges": edges,
        "unmapped": unmapped,
    }


def _parse_harness(ast: AstValue, lines: list[str]) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []

    pipeline_ast = ast.children.get("pipeline")
    if pipeline_ast is None or not isinstance(pipeline_ast.value, dict):
        return {
            "ok": False,
            "error": "Harness YAML must contain a top-level 'pipeline:' mapping.",
            "trigger": None,
            "nodes": [],
            "edges": [],
            "unmapped": [],
        }

    p_name = str(pipeline_ast.value.get("name") or "Harness Pipeline")
    trigger = _make_node(
        node_id="trigger",
        kind="trigger",
        label=p_name,
        sublabel="Harness trigger",
        span=Span(start_line=pipeline_ast.span.start_line, end_line=min(pipeline_ast.span.start_line + 2, len(lines) or 1)),
        source_type="yaml_trigger",
    )
    nodes.append(trigger)

    stages_ast = pipeline_ast.children.get("stages")
    if stages_ast is None or not stages_ast.items:
        return {
            "ok": False,
            "error": "Harness pipeline is missing a non-empty 'stages:' list.",
            "trigger": trigger,
            "nodes": nodes,
            "edges": edges,
            "unmapped": unmapped,
        }

    prev_stage_id = "trigger"
    for s_idx, stage_wrapper in enumerate(stages_ast.items, start=1):
        stage_ast = stage_wrapper.children.get("stage") if isinstance(stage_wrapper.value, dict) else None
        if stage_ast is None or not isinstance(stage_ast.value, dict):
            unmapped_id = f"unmapped:stage:{s_idx}"
            nodes.append(
                _make_node(
                    node_id=unmapped_id,
                    kind="unmapped",
                    label="unmapped stage",
                    sublabel=f"Stage {s_idx}",
                    span=_normalize_span_end(lines, stage_wrapper.span.start_line, stage_wrapper.span.end_line),
                    source_type="yaml_unmapped",
                )
            )
            edges.append(_make_edge(prev_stage_id, unmapped_id, kind="flow"))
            unmapped.append({"id": unmapped_id, "reason": f"Stage {s_idx} is missing a 'stage:' mapping."})
            prev_stage_id = unmapped_id
            continue

        stage_val = stage_ast.value
        stage_ident = str(stage_val.get("identifier") or f"stage_{s_idx}")
        stage_name = str(stage_val.get("name") or stage_ident)
        stage_type = str(stage_val.get("type") or "CI")
        stage_id = f"job:{stage_ident}"
        stage_span = _normalize_span_end(lines, stage_ast.span.start_line, stage_ast.span.end_line)

        nodes.append(
            _make_node(
                node_id=stage_id,
                kind="gate" if stage_type == "Approval" else "job",
                label=stage_name,
                sublabel=f"Harness {stage_type}",
                span=stage_span,
                source_type="yaml_job",
                meta={"stage_key": stage_ident, "stage_type": stage_type},
            )
        )
        edges.append(_make_edge(prev_stage_id, stage_id, kind="flow"))
        prev_stage_id = stage_id

        spec_ast = stage_ast.children.get("spec")
        exec_ast = spec_ast.children.get("execution") if spec_ast else None
        steps_ast = exec_ast.children.get("steps") if exec_ast else None

        if steps_ast and steps_ast.items:
            prev_step_id = stage_id
            for st_idx, step_wrapper in enumerate(steps_ast.items, start=1):
                step_ast = step_wrapper.children.get("step") if isinstance(step_wrapper.value, dict) else None
                if step_ast is None or not isinstance(step_ast.value, dict):
                    continue
                sv = step_ast.value
                st_type = str(sv.get("type") or "")
                st_name = str(sv.get("name") or sv.get("identifier") or f"Step {st_idx}")
                st_span = _normalize_span_end(lines, step_ast.span.start_line, step_ast.span.end_line)
                st_id = f"step:{stage_ident}:{st_idx}"
                spec_val = sv.get("spec") if isinstance(sv.get("spec"), dict) else {}
                cmd = str(spec_val.get("command") or "")
                script = str((spec_val.get("source") or {}).get("spec", {}).get("script") or "") if isinstance(spec_val.get("source"), dict) else ""
                combined_text = f"{st_name} {cmd} {script}"
                needs_input = bool(_PLACEHOLDER_RE.search(combined_text))

                if st_type not in _KNOWN_HARNESS_STEP_TYPES:
                    unmapped_id = f"unmapped:{stage_ident}:{st_idx}"
                    nodes.append(
                        _make_node(
                            node_id=unmapped_id,
                            kind="unmapped",
                            label="unmapped step",
                            sublabel=f"{st_type or 'unknown'}: {st_name}",
                            span=st_span,
                            parent_id=stage_id,
                            source_type="yaml_unmapped",
                            meta={"reason": f"Unsupported Harness step type '{st_type}'."},
                        )
                    )
                    edges.append(_make_edge(prev_step_id, unmapped_id, kind="flow"))
                    unmapped.append({"id": unmapped_id, "reason": f"Unsupported Harness step type '{st_type}'."})
                    prev_step_id = unmapped_id
                    continue

                kind = "gate" if st_type in _APPROVAL_STEP_TYPES else "step"
                sublabel = "needs your input" if needs_input else st_type
                nodes.append(
                    _make_node(
                        node_id=st_id,
                        kind=kind,
                        label=st_name,
                        sublabel=sublabel,
                        span=st_span,
                        parent_id=stage_id,
                        needs_input=needs_input,
                        fact_key="dockerfile" if "docker" in combined_text.lower() else ("test_framework" if _TEST_CMD_RE.search(combined_text) else None),
                        source_type="yaml_step",
                        meta={"step_type": st_type},
                    )
                )
                edges.append(_make_edge(prev_step_id, st_id, kind="flow"))
                prev_step_id = st_id

                if st_type in _DOCKER_PUSH_STEP_TYPES:
                    repo_name = str(spec_val.get("repo") or spec_val.get("image") or "image")
                    img_id = f"artifact:image:{stage_ident}:{st_idx}"
                    reg_id = f"registry:{stage_ident}:{st_idx}"
                    nodes.append(
                        _make_node(
                            node_id=img_id,
                            kind="artifact",
                            label="Docker image",
                            sublabel=repo_name[:30],
                            span=st_span,
                            parent_id=stage_id,
                            is_artifact=True,
                            fact_key="dockerfile",
                            source_type="yaml_artifact",
                        )
                    )
                    nodes.append(
                        _make_node(
                            node_id=reg_id,
                            kind="registry",
                            label=_extract_registry(repo_name),
                            sublabel="Harness registry",
                            span=st_span,
                            parent_id=stage_id,
                            is_artifact=True,
                            fact_key="dockerfile",
                            source_type="yaml_artifact",
                        )
                    )
                    edges.append(_make_edge(st_id, img_id, label="build", kind="artifact"))
                    edges.append(_make_edge(img_id, reg_id, label="push", kind="artifact"))
                elif "docker build" in cmd.lower():
                    img_id = f"artifact:image:{stage_ident}:{st_idx}"
                    nodes.append(
                        _make_node(
                            node_id=img_id,
                            kind="artifact",
                            label="Docker image",
                            sublabel="Container build",
                            span=st_span,
                            parent_id=stage_id,
                            is_artifact=True,
                            fact_key="dockerfile",
                            source_type="yaml_artifact",
                        )
                    )
                    edges.append(_make_edge(st_id, img_id, label="docker build", kind="artifact"))

        # Rollback branch steps (`spec.execution.rollbackSteps`).
        rollback_ast = exec_ast.children.get("rollbackSteps") if exec_ast else None
        if rollback_ast and rollback_ast.items:
            prev_rb_id = stage_id
            for rb_idx, rb_wrapper in enumerate(rollback_ast.items, start=1):
                rb_ast = rb_wrapper.children.get("step") if isinstance(rb_wrapper.value, dict) else None
                if rb_ast is None or not isinstance(rb_ast.value, dict):
                    continue
                rb_name = str(rb_ast.value.get("name") or f"Rollback {rb_idx}")
                rb_id = f"rollback:{stage_ident}:{rb_idx}"
                nodes.append(
                    _make_node(
                        node_id=rb_id,
                        kind="rollback",
                        label=rb_name,
                        sublabel="Rollback branch",
                        span=_normalize_span_end(lines, rb_ast.span.start_line, rb_ast.span.end_line),
                        parent_id=stage_id,
                        source_type="yaml_rollback",
                    )
                )
                edges.append(_make_edge(prev_rb_id, rb_id, label="on failure" if rb_idx == 1 else "", kind="rollback"))
                prev_rb_id = rb_id

    return {
        "trigger": trigger,
        "nodes": nodes,
        "edges": edges,
        "unmapped": unmapped,
    }


def _is_deploy_placeholder(job_val: dict[str, Any]) -> bool:
    steps = job_val.get("steps")
    if isinstance(steps, list):
        for step in steps:
            if isinstance(step, dict):
                text = f"{step.get('name', '')} {step.get('run', '')}"
                if _PLACEHOLDER_RE.search(text):
                    return True
    return False


def _infer_gha_step_label(uses: str, run_cmd: str, idx: int) -> str:
    if uses:
        return uses.split("@", 1)[0].split("/")[-1]
    if run_cmd:
        first = run_cmd.strip().splitlines()[0]
        return first[:32] + ("…" if len(first) > 32 else "")
    return f"Step {idx}"


def _infer_gha_fact_key(uses: str, run_cmd: str) -> str | None:
    low = f"{uses} {run_cmd}".lower()
    if "setup-python" in low or "setup-node" in low or "setup-java" in low or "setup-go" in low:
        return "version"
    if "checkout" in low:
        return "language"
    if "docker" in low:
        return "dockerfile"
    if "ruff" in low or "flake8" in low or "eslint" in low or "go vet" in low:
        return "linter"
    if "pytest" in low or "npm test" in low or "vitest" in low or "jest" in low or "mvn test" in low or "gradlew test" in low or "go test" in low:
        return "test_framework"
    if "pip install" in low or "npm ci" in low or "pnpm install" in low or "yarn install" in low or "mvn" in low or "gradle" in low or "go build" in low:
        return "build_tool"
    return None

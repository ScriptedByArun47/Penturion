"""HTML response input extraction and normalized parameter collection for Penturion."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from app.scanners.agent_context import AgentExecutionContext
from app.scanners.scope import ScopeValidationError, validate_target_in_scope


_SKIP_PATH_FRAGMENTS = (
    "/logout",
    "/signout",
    "/delete",
    "/remove",
    "/destroy",
    "/revoke",
)

_LOCATION_PRIORITY = {
    "query": 0,
    "form_body": 1,
    "json_body": 1,
    "hidden": 2,
    "path_or_header": 3,
}

_JS_FETCH_BODY_RE = re.compile(
    r"""(?:fetch|axios\.(?:post|put|patch))\s*\(\s*["']([^"']+)["']\s*,\s*\{[\s\S]{0,400}?"""
    r"""(?:body\s*:\s*JSON\.stringify\s*\(\s*\{([^}]{1,300})\}|\bdata\s*:\s*\{([^}]{1,300})\})""",
    re.IGNORECASE,
)
_JS_KEY_RE = re.compile(r"""["']?([A-Za-z_][A-Za-z0-9_]{0,40})["']?\s*:""")


@dataclass(frozen=True)
class ExtractedFormField:
    name: str
    input_type: str = "text"
    default_value: str = "test"
    location: str = "form_body"  # form_body | query | hidden


@dataclass(frozen=True)
class ExtractedForm:
    action: str
    method: str
    enctype: str
    fields: tuple[ExtractedFormField, ...] = ()
    attributes: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class NormalizedParameter:
    """Normalized user-controllable parameter passed to active fuzzing agents."""

    name: str
    value: str
    source_url: str
    target_url: str
    method: str
    content_type: str
    location: str  # query | form_body | json_body | hidden
    form_action: str | None
    discovery_source: str
    input_type: str = "text"
    priority: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)


class _HTMLInputParser(HTMLParser):
    """Fault-tolerant HTML parser handling malformed HTML, multiple forms, and all input controls."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.script_srcs: list[str] = []
        self.base_href: str | None = None
        self.forms: list[ExtractedForm] = []

        self._in_form = False
        self._form_action = ""
        self._form_method = "GET"
        self._form_enctype = "application/x-www-form-urlencoded"
        self._form_attrs: dict[str, str] = {}
        self._form_fields: list[ExtractedFormField] = []
        self._seen_field_names: set[str] = set()

        self._current_select_name: str | None = None
        self._current_select_default: str | None = None
        self._in_textarea_name: str | None = None
        self._textarea_chunks: list[str] = []

    def _add_field(self, name: str, input_type: str, value: str) -> None:
        clean_name = name.strip()
        if not clean_name or clean_name in self._seen_field_names:
            return
        self._seen_field_names.add(clean_name)
        itype = (input_type or "text").strip().lower()
        location = (
            "hidden"
            if itype == "hidden"
            else "query"
            if self._form_method == "GET"
            else "form_body"
        )
        safe_val = value.strip() if value and value.strip() else ("1" if itype == "number" else "test")
        self._form_fields.append(
            ExtractedFormField(
                name=clean_name,
                input_type=itype,
                default_value=safe_val,
                location=location,
            )
        )

    def _flush_form(self) -> None:
        if not self._in_form:
            return
        self.forms.append(
            ExtractedForm(
                action=self._form_action,
                method=self._form_method,
                enctype=self._form_enctype,
                fields=tuple(self._form_fields),
                attributes=dict(self._form_attrs),
            )
        )
        self._in_form = False
        self._form_fields = []
        self._seen_field_names = set()
        self._current_select_name = None
        self._current_select_default = None
        self._in_textarea_name = None
        self._textarea_chunks = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs if k}

        if t == "base":
            href = attr_map.get("href", "").strip()
            if href and not self.base_href:
                self.base_href = href
            return

        if t == "meta":
            equiv = attr_map.get("http-equiv", "").strip().lower()
            content = attr_map.get("content", "")
            if equiv == "refresh" and "url=" in content.lower():
                m = re.search(r"url\s*=\s*['\"]?([^'\"\s;]+)", content, re.IGNORECASE)
                if m:
                    self.links.append(m.group(1).strip())
            return

        if t in {"a", "area"}:
            href = attr_map.get("href", "").strip()
            if href:
                self.links.append(href)
            hx_get = attr_map.get("hx-get", "").strip()
            if hx_get:
                self.links.append(hx_get)
            return

        if t == "link":
            href = attr_map.get("href", "").strip()
            rel = attr_map.get("rel", "").lower()
            as_attr = attr_map.get("as", "").lower()
            if href:
                if "modulepreload" in rel or as_attr == "script":
                    self.script_srcs.append(href)
                elif "stylesheet" not in rel and "icon" not in rel:
                    self.links.append(href)
            return

        if t == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.script_srcs.append(src)
                self.links.append(src)
            return

        if t == "iframe":
            src = attr_map.get("src", "").strip()
            if src:
                self.links.append(src)
            return

        hx_get = attr_map.get("hx-get", "").strip()
        if hx_get:
            self.links.append(hx_get)

        if t == "form":
            if self._in_form:
                self._flush_form()
            self._in_form = True
            self._form_action = attr_map.get("action", "").strip()
            raw_method = attr_map.get("method", "GET").strip().upper()
            self._form_method = raw_method if raw_method in {"GET", "POST", "PUT", "PATCH", "DELETE"} else "GET"
            self._form_enctype = (
                attr_map.get("enctype", "").strip().lower()
                or "application/x-www-form-urlencoded"
            )
            self._form_attrs = {
                k: v for k, v in attr_map.items() if k in {"id", "name", "class", "enctype"} and v
            }
            return

        if not self._in_form:
            return

        if t == "input":
            name = attr_map.get("name", "")
            itype = attr_map.get("type", "text")
            val = attr_map.get("value", "")
            if name:
                self._add_field(name, itype, val)
        elif t == "textarea":
            name = attr_map.get("name", "").strip()
            if name:
                self._in_textarea_name = name
                self._textarea_chunks = []
        elif t == "select":
            name = attr_map.get("name", "").strip()
            if name:
                self._current_select_name = name
                self._current_select_default = None
        elif t == "option" and self._current_select_name:
            val = attr_map.get("value", "").strip()
            if val and (self._current_select_default is None or "selected" in attr_map):
                self._current_select_default = val
        elif t == "button":
            name = attr_map.get("name", "")
            btype = attr_map.get("type", "submit")
            val = attr_map.get("value", "")
            if name:
                self._add_field(name, btype, val)

    def handle_data(self, data: str) -> None:
        if self._in_textarea_name:
            self._textarea_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "textarea" and self._in_textarea_name:
            text_val = "".join(self._textarea_chunks).strip()
            self._add_field(self._in_textarea_name, "textarea", text_val)
            self._in_textarea_name = None
            self._textarea_chunks = []
        elif t == "select" and self._current_select_name:
            self._add_field(
                self._current_select_name,
                "select",
                self._current_select_default or "test",
            )
            self._current_select_name = None
            self._current_select_default = None
        elif t == "form":
            self._flush_form()

    def close(self) -> None:
        super().close()
        if self._in_form:
            self._flush_form()


def extract_html_crawl_details(html: str) -> tuple[str | None, list[str], list[str], list[ExtractedForm]]:
    """Parse (<base href>, links, script_srcs, forms) from an HTML response."""
    parser = _HTMLInputParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        pass
    return parser.base_href, parser.links, parser.script_srcs, parser.forms


def extract_html_inputs(html: str) -> tuple[list[str], list[ExtractedForm]]:
    """Parse links and forms (including malformed HTML) from an HTML response."""
    _, links, _, forms = extract_html_crawl_details(html)
    return links, forms


def extract_js_api_calls(js_text: str) -> list[tuple[str, str, list[str]]]:
    """Extract (path, method, json_body_keys) hints from fetch/axios JS calls."""
    results: list[tuple[str, str, list[str]]] = []
    seen: set[tuple[str, str]] = set()
    for match in _JS_FETCH_BODY_RE.finditer(js_text or ""):
        path = match.group(1).strip()
        raw_obj = match.group(2) or match.group(3) or ""
        keys = list(dict.fromkeys(m.group(1) for m in _JS_KEY_RE.finditer(raw_obj)))
        if not path or not keys:
            continue
        dedup = (path, "POST")
        if dedup not in seen:
            seen.add(dedup)
            results.append((path, "POST", keys[:10]))
    return results


def _is_safe_target_url(url: str, context: AgentExecutionContext) -> bool:
    lower_path = urlsplit(url).path.lower()
    if any(frag in lower_path for frag in _SKIP_PATH_FRAGMENTS):
        return False
    try:
        validate_target_in_scope(url, context.authorized_value, context.target_type)
        return True
    except ScopeValidationError:
        return False


def collect_normalized_parameters(
    context: AgentExecutionContext,
    *,
    max_endpoints: int = 30,
    max_params_per_url: int = 8,
) -> list[NormalizedParameter]:
    """Collect, normalize, deduplicate, and prioritize parameters from all discovered assets."""
    collected: list[NormalizedParameter] = []
    seen_keys: set[tuple[str, str, str, str]] = set()  # (method, target_url_base, location, name)

    def _add(param: NormalizedParameter) -> None:
        parsed = urlsplit(param.target_url)
        base = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
        dedup = (param.method.upper(), base, param.location, param.name)
        if dedup in seen_keys:
            return
        seen_keys.add(dedup)
        collected.append(param)

    for asset in context.discovered_assets:
        if asset.scope_status not in (None, "in_scope"):
            continue
        if asset.asset_type not in {"endpoint", "url"}:
            continue
        if not _is_safe_target_url(asset.value, context):
            continue

        parsed = urlsplit(asset.value)
        meta = asset.metadata if isinstance(asset.metadata, dict) else {}
        source = str(meta.get("discovered_from") or meta.get("source_js") or asset.source_agent or "crawl")
        method = str(meta.get("method") or "GET").upper()

        # 1. URL query parameters
        if parsed.query:
            pairs = parse_qsl(parsed.query, keep_blank_values=True)[:max_params_per_url]
            input_types = meta.get("input_types") if isinstance(meta.get("input_types"), dict) else {}
            input_locs = meta.get("input_locations") if isinstance(meta.get("input_locations"), dict) else {}
            for pname, pval in pairs:
                loc = str(input_locs.get(pname) or "query")
                itype = str(input_types.get(pname) or "text")
                _add(
                    NormalizedParameter(
                        name=pname,
                        value=pval or "test",
                        source_url=source,
                        target_url=asset.value,
                        method="GET",
                        content_type="application/x-www-form-urlencoded",
                        location=loc,
                        form_action=str(meta.get("form_action") or "") or None,
                        discovery_source=asset.source_agent or source,
                        input_type=itype,
                        priority=_LOCATION_PRIORITY.get(loc, 1),
                        metadata=dict(meta),
                    )
                )

        # 2. Form / POST / JSON body parameters
        raw_params = meta.get("form_params")
        if method in {"POST", "PUT", "PATCH"} and isinstance(raw_params, list) and raw_params:
            is_json = bool(meta.get("openapi_path") or meta.get("content_type") == "application/json")
            ctype = "application/json" if is_json else str(meta.get("content_type") or "application/x-www-form-urlencoded")
            defaults = meta.get("default_values") if isinstance(meta.get("default_values"), dict) else {}
            input_types = meta.get("input_types") if isinstance(meta.get("input_types"), dict) else {}
            input_locs = meta.get("input_locations") if isinstance(meta.get("input_locations"), dict) else {}
            for raw_name in raw_params[:max_params_per_url]:
                if not isinstance(raw_name, str) or not raw_name.strip():
                    continue
                pname = raw_name.strip()
                default_loc = "json_body" if is_json else "form_body"
                loc = str(input_locs.get(pname) or default_loc)
                itype = str(input_types.get(pname) or "text")
                pval = str(defaults.get(pname) if pname in defaults else "test")
                _add(
                    NormalizedParameter(
                        name=pname,
                        value=pval,
                        source_url=source,
                        target_url=asset.value,
                        method=method,
                        content_type=ctype,
                        location=loc,
                        form_action=str(meta.get("form_action") or asset.value),
                        discovery_source=asset.source_agent or source,
                        input_type=itype,
                        priority=_LOCATION_PRIORITY.get(loc, 1),
                        metadata=dict(meta),
                    )
                )

    collected.sort(key=lambda p: (p.priority, p.method, p.target_url, p.name))

    # Bound to max_endpoints distinct (method, base_url) pairs
    bounded: list[NormalizedParameter] = []
    endpoints_seen: set[tuple[str, str]] = set()
    for p in collected:
        ep_key = (p.method, urlsplit(p.target_url).path)
        if ep_key not in endpoints_seen:
            if len(endpoints_seen) >= max_endpoints:
                continue
            endpoints_seen.add(ep_key)
        bounded.append(p)
    return bounded

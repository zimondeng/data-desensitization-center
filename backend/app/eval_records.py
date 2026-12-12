from __future__ import annotations

import csv
import io
import json
from zipfile import ZipFile

from openpyxl import load_workbook

from app.common.errors import BadRequestError

FIELDS = ("question", "answer", "reference", "context", "code", "tags")
ALIASES = {
    "question": ("问题", "query", "input_text", "用户咨询内容", "用户问题"),
    "answer": ("实际回答", "actual_output", "response", "机器人回复", "AI回答", "回答"),
    "reference": ("参考答案", "expected_output", "标准答案", "人工标注答案"),
    "context": ("参考上下文", "reference_contexts_json", "上下文"),
    "code": ("样本编号", "id", "case_code"),
    "tags": ("标签", "tag"),
}


def _text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _finish(rows, invalid, errors, columns, mapping, hits):
    changed = sum(1 for row in rows if row.pop("_changed"))
    return {
        "columns": columns, "mapping": mapping, "rows": rows, "invalid": invalid,
        "errors": errors[:50], "changed": changed, "replacements": sum(hits.values()), "hits": hits,
    }


def process_sample(sample, engine, snapshot):
    if not isinstance(sample, dict):
        raise BadRequestError("样本格式错误")
    extra = sample.get("extra") if isinstance(sample.get("extra"), dict) else {}
    payload = {key: sample.get(key, "") for key in FIELDS}
    for index, key in enumerate(extra, 1):
        payload[f"extra_{index}"] = extra[key]
    result = engine.mask_structured_record(payload, snapshot)
    masked, hits = result.masked_payload, dict(result.hit_counts)
    row = {key: masked.get(key, payload[key]) for key in FIELDS}
    row["extra"] = {f"column_{i}": masked.get(f"extra_{i}", "") for i, _key in enumerate(extra, 1)}
    original = {key: sample.get(key, "") for key in FIELDS}
    original["extra"] = {f"column_{i}": extra[key] for i, key in enumerate(extra, 1)}
    row["_changed"] = row != original
    return _finish([row], 0, [], [], {}, hits)


def _table(content, fmt):
    if len(content) > 20 * 1024 * 1024:
        raise BadRequestError("文件不能超过 20 MB")
    if fmt == "jsonl":
        records = []
        for line in content.decode("utf-8-sig").splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if not isinstance(item, dict):
                raise BadRequestError("JSONL 每行必须是对象")
            records.append({key: _text(value) for key, value in item.items()})
        headers = list(dict.fromkeys(key for row in records for key in row))
        return headers, records
    if fmt == "xlsx":
        with ZipFile(io.BytesIO(content)) as archive:
            if sum(info.file_size for info in archive.infolist()) > 100 * 1024 * 1024:
                raise BadRequestError("工作簿解压后超过 100 MB，请分批导入")
        book = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
        try:
            grid = [list(row) for row in book.worksheets[0].iter_rows(values_only=True)]
        finally:
            book.close()
    elif fmt == "csv":
        grid = list(csv.reader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True))
    else:
        raise BadRequestError("请选择 Excel、CSV 或 JSONL 文件")
    if not grid:
        raise BadRequestError("文件没有表头")
    headers = [_text(item).strip() for item in grid[0]]
    if not headers or not all(headers) or len(set(headers)) != len(headers) or len(headers) > 100:
        raise BadRequestError("首行需要填写完整且不重复的列名")
    records = []
    for values in grid[1:]:
        if not any(value is not None and value != "" for value in values):
            continue
        records.append({headers[i]: _text(values[i] if i < len(values) else "") for i in range(len(headers))})
    return headers, records


def _choose(headers, requested):
    if requested:
        if any(name not in headers for name in requested.values()):
            raise BadRequestError("列映射无效")
        return dict(requested)
    found = {}
    for field, aliases in ALIASES.items():
        match = next((name for name in headers if name == field or name in aliases), None)
        if match:
            found[field] = match
    return found


def process_file(content, fmt, mapping, engine, snapshot):
    try:
        headers, records = _table(content, fmt)
    except (UnicodeError, json.JSONDecodeError, csv.Error, ValueError):
        raise BadRequestError("文件无法读取，请检查格式") from None
    if len(records) > 10000:
        raise BadRequestError("每次最多导入 10000 条样本")
    chosen = _choose(headers, mapping)
    used, shown = set(), {}
    for name in headers:
        label = engine.mask_text(name[:120], snapshot).masked_text or "列"
        safe = label
        number = 2
        while safe in used:
            safe = f"{label}_{number}"
            number += 1
        used.add(safe)
        shown[name] = safe
    safe_mapping = {field: shown[source] for field, source in chosen.items()}
    columns = [shown[name] for name in headers]
    if "question" not in chosen or "answer" not in chosen:
        return _finish([], 0, ["请选择问题和实际回答对应的列"], columns, safe_mapping, {})
    rows, invalid, errors, hits = [], 0, [], {}
    for number, record in enumerate(records, 2):
        payload = {field: record.get(chosen[field], "") for field in FIELDS if field in chosen}
        extra = {field.removeprefix("extra."): record.get(source, "") for field, source in chosen.items() if field.startswith("extra.")}
        if extra:
            payload["extra"] = extra
        if not payload.get("question", "").strip() or not payload.get("answer", "").strip():
            invalid += 1
            errors.append(f"第 {number} 行缺少问题或实际回答")
            continue
        result = engine.mask_structured_record(payload, snapshot)
        out = result.masked_payload
        row = {field: out.get(field, "") for field in FIELDS}
        row["extra"] = out.get("extra") if isinstance(out.get("extra"), dict) else {}
        original = {field: payload.get(field, "") for field in FIELDS}
        original["extra"] = payload.get("extra", {})
        row["_changed"] = {field: row[field] for field in (*FIELDS, "extra")} != original
        rows.append(row)
        for label, count in result.hit_counts.items():
            hits[label] = hits.get(label, 0) + int(count)
    return _finish(rows, invalid, errors, columns, safe_mapping, hits)

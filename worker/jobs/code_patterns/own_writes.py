"""SecFlash's own line rules about what gets written from outside: every field of a record
filled from a request (mass assignment: Rails permit! and unlisted params, Laravel's $guarded
and $request->all(), Django forms that take "__all__", a whole request body in JavaScript and
Python) and archive entries written to disk under their own names (zip slip), or an uploaded
archive unpacked as it came. Each rule is written from the language's and the framework's own
documentation; none comes from another scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found, readers), .own_web (MONGO, RAW, PY_JSON),
.own_text. Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator
from dataclasses import replace

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source, Span, code_at, pairs
from worker.jobs.code_patterns.own_text import close_of, split_top
from worker.jobs.code_patterns.own_web import MONGO, PY_JSON, RAW

# --- every field of a record written from a request -------------------------------------------

_JS_BODY = re.compile(r"(?:\.\.\.\s*)?(?:req|request|ctx\s*\.\s*request)\s*\.\s*body")
_JS_WRITE = re.compile(
    r"(?<![\w$.])[A-Z][\w$]*\s*\.\s*(?:create|insertMany|bulkCreate|build|update|updateOne"
    r"|updateMany|findByIdAndUpdate|findOneAndUpdate|findOneAndReplace|replaceOne|upsert)\s*\("
    r"|(?<![\w$])new\s+[A-Z][\w$]*\s*\(|\.\s*(?:create|update|upsert|createMany|updateMany)\s*\("
)
_JS_MERGE = re.compile(
    r"(?<![\w$.])(?:Object\s*\.\s*assign|(?:_|lodash)\s*\.\s*(?:assign|merge|extend|defaults))\s*\("
)
_JS_SET = re.compile(r"(?<![\w$])(?!res\b|response\b)[\w$]+\s*\.\s*set\s*\(")


def _whole_body(src: Source, span: Span) -> int:
    """The line of the request body when the expression is all of it (req.body, a name that
    was given req.body, or an object that spreads it), else 0."""
    text = code_at(src, span)
    if _JS_BODY.fullmatch(text):
        return src.line(span[0])
    if re.fullmatch(r"[A-Za-z_$][\w$]*", text):
        for start, a, b, appended in src.assignments(text, span[0])[:1]:
            whole = "{" not in src.bare[start:a]  # const { name } = req.body takes one field
            if whole and not appended and _JS_BODY.fullmatch(src.bare[a:b].strip().rstrip(";")):
                return src.line(start)
        return 0
    if text.startswith("{"):
        for key, value in pairs(src, span):
            raw = code_at(src, value)
            if (key in ("", "data") and _JS_BODY.fullmatch(raw)) or (
                key == "data" and _whole_body(src, value)
            ):
                return src.line(value[0])
    return 0


def _js_massassign(src: Source) -> Iterator[Found]:
    rule = "own-js-massassign"
    if not _JS_BODY.search(src.bare):
        return
    for call in src.calls(_JS_WRITE):
        method_only = src.bare[call.start] == "."
        # A method of a name we can't place: only its first argument, and only an object
        # ({ data: req.body }). service.update(req, { ...req.body }) hands the request on.
        for arg in call.args[:1] if method_only else call.args:
            if method_only and not code_at(src, arg).startswith("{"):
                continue
            if origin := _whole_body(src, arg):
                yield src.found(rule, call.start, origin)
                break
    for call in src.calls(_JS_MERGE):
        if len(call.args) < 2 or code_at(src, call.args[0]) in ("{}", ""):
            continue  # a copy into a new object
        for arg in call.args[1:]:
            if origin := _whole_body(src, arg):
                yield src.found(rule, call.start, origin)
                break
    for call in src.calls(_JS_SET):
        if len(call.args) == 1 and (origin := _whole_body(src, call.args[0])):
            yield src.found(rule, call.start, origin)


_RB_WRITE = re.compile(
    r"(?<![\w.])(?P<to>[A-Z]\w*(?:::[A-Z]\w*)*|@{0,2}[a-z_]\w*)\s*\.\s*"
    r"(?:new|create!?|update!?|update_attributes!?|assign_attributes|insert|upsert|build"
    r"|attributes\s*=)\s*[( ]?\s*params(?:\s*\[\s*(?P<key>[^\]\n]*?)\s*\])?"
    r"(?P<open>\s*\.\s*to_unsafe_h(?:ash)?)?\s*\)?[ \t]*(?=$|\n|\s(?:if|unless)\b)",
    re.M,
)
_RB_OPEN = re.compile(r"\.\s*permit!|permit_all_parameters\s*=\s*true")
_RB_RECORD = re.compile(
    r"\.\s*(?:new|create!?|update!?|update_attributes!?|assign_attributes|insert|upsert|build)\s*\("
    r"|\.\s*attributes\s*="
)
_RB_RECORD_CALL = re.compile(
    r"(?<![\w.])@{0,2}[a-z_]\w*\s*\.\s*(?:new|create!?|update!?|update_attributes!?"
    r"|assign_attributes|insert|upsert|where|find_by)\s*\("
)
_RB_NAME = re.compile(r"\s*[a-z_]\w*\s*")
_RB_OPENED = re.compile(r"(?<![\w.:@])params\b[^\n]*?\.\s*(?:to_unsafe_h(?:ash)?|permit!)")
_RB_RETURNED = re.compile(r"\s*(?:return\s+)?params\b.*\.\s*permit!\s*")
_RAILS_CONTROLLER = re.compile(r"<\s*[\w:]*Controller\b")
_RB_HANDLER = re.compile(
    r"<\s*[\w:]*Controller\b|Sinatra|(?m:^\s*(?:get|post|put|patch|delete)\s+['\"/])"
)


def _snake(name: str) -> str:
    last = name.rsplit("::", 1)[-1].lstrip("@")
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", last).lower()


def _rb_massassign(src: Source) -> Iterator[Found]:
    for m in _RB_OPEN.finditer(src.bare):
        a, b = src.statement(m.start())
        line = src.bare[a:b]
        # permit! handed to a record, or what a ..._params method returns. Used only to read
        # the request (params.permit!.to_h.slice(...)) it opens nothing.
        if "permit_all" in m.group(0) or _RB_RECORD.search(line) or _RB_RETURNED.fullmatch(line):
            yield src.found("own-rb-massassign", m.start(), src.line(m.start()))
    handler = bool(_RB_HANDLER.search(src.clean))
    rails = bool(_RAILS_CONTROLLER.search(src.bare))
    for m in _RB_WRITE.finditer(src.bare):
        if m.group("key") is None:
            if not handler:
                continue  # a method's own argument that happens to be called params
        elif src.clean[m.start("key") : m.end("key")].strip(":'\"") != _snake(m.group("to")):
            continue  # User.new(params[:user]) is the shape; Finder.new(params[:url]) is not
        # Rails refuses unlisted parameters by itself; to_unsafe_h and plain Ruby don't.
        raw = rails and not m.group("open")
        rule = "own-rb-massassign-raw" if raw else "own-rb-massassign"
        yield src.found(rule, m.start(), src.line(m.start()))
    # A name that holds params with every field opened (to_unsafe_h, permit!), handed to a
    # record a few lines on: user_params = params[:user].to_unsafe_h ... user.update(user_params).
    for call in src.calls(_RB_RECORD_CALL):
        one_name = len(call.args) == 1 and _RB_NAME.fullmatch(src.bare[slice(*call.args[0])])
        if one_name and (origin := src.dirty(*call.args[0], sources=_RB_OPENED)):
            yield src.found("own-rb-massassign", call.start, origin)


_PHP_ALL = re.compile(
    r"\$(?:request|req)\s*->\s*(?:all|input|post|toArray)\s*\(\s*\)"
    r"|request\s*\(\s*\)\s*->\s*(?:all|input|post)\s*\(\s*\)"
    r"|(?:Request|Input)\s*::\s*all\s*\(\s*\)|\$_(?:POST|GET|REQUEST)"
)
_PHP_WRITE = re.compile(
    r"(?:(?P<model>(?<![\w$\\])[A-Z]\w*)\s*::|->)\s*"
    r"(?P<how>create|forceCreate|update|fill|forceFill|insert|firstOrCreate|updateOrCreate|make)"
    r"\s*\("
)
_PHP_UNGUARDED = re.compile(r"\$guarded\s*=\s*(?:\[\s*\]|array\s*\(\s*\))")
_PHP_CLASS = re.compile(r"(?<![\w$])class\s+(\w+)")
_PHP_FORCED = {"forceCreate", "forceFill", "insert"}


def _php_whole_input(src: Source, span: Span) -> int:
    text = code_at(src, span)
    if _PHP_ALL.fullmatch(text):
        return src.line(span[0])
    if re.fullmatch(r"\$\w+", text):
        for start, a, b, appended in src.assignments(text, span[0])[:1]:
            if not appended and _PHP_ALL.fullmatch(src.bare[a:b].strip().rstrip(";").strip()):
                return src.line(start)
    return 0


def _php_massassign(src: Source) -> Iterator[Found]:
    for m in _PHP_UNGUARDED.finditer(src.bare):
        name = _PHP_CLASS.search(src.bare)
        yield src.found("own-php-unguarded", m.start(), tag=name.group(1) if name else "")
    for m in _PHP_WRITE.finditer(src.bare):
        end = close_of(src.bare, m.end() - 1)
        if end < 0:
            continue
        args = split_top(src.bare, m.end(), end)
        # A model's own update() and fill() take the fields first; Model::updateOrCreate
        # takes them second. A helper that takes a record and then the fields is not this.
        for arg in args if m.group("model") else args[:1]:
            if origin := _php_whole_input(src, arg):
                forced = m.group("how") in _PHP_FORCED
                rule = "own-php-massassign" if forced else "own-php-massassign-fillable"
                yield src.found(rule, m.start(), origin, tag=m.group("model") or "")
                break


def _php_settle(by_file: dict[str, list[Found]]) -> None:
    """Laravel only writes the fields a model lists as fillable, unless the model turned that
    off ($guarded = []). So all request fields passed to a model with that switch is the hole;
    passed to any other model it is a note."""
    open_models = {
        f.tag for found in by_file.values() for f in found if f.rule == "own-php-unguarded"
    } - {""}
    for found in by_file.values():
        for i, f in enumerate(found):
            if f.rule == "own-php-massassign-fillable" and f.tag in open_models:
                found[i] = replace(f, rule="own-php-massassign")


_PY_ALL_FIELDS = re.compile(r"(?m)^([ \t]+)fields\s*=\s*(['\"])__all__\2")
_PY_FORM_CLASS = re.compile(r"class\s+\w+\s*\([^)\n]*(?:ModelForm|ModelSerializer)[^)\n]*\)")
_PY_WRITE = re.compile(
    r"(?:(?<![\w.])[A-Z]\w*|\.\s*(?:create|update|update_or_create|get_or_create))\s*\("
)
_PY_INSERT = re.compile(r"\.\s*(?:insert_one|replace_one)\s*\(")
_PY_SETATTR = re.compile(r"(?m)^[ \t]*for\s+(\w+)\s*,\s*\w+\s+in\s+(.+?)\.items\(\)\s*:")
_PY_BODY = re.compile(r"(?<![\w])request\s*\.\s*(?:json|get_json|data|form|POST|values)\b")


def _py_massassign(src: Source) -> Iterator[Found]:
    for m in _PY_ALL_FIELDS.finditer(src.clean):
        if src.is_code(m.end(1)) and _PY_FORM_CLASS.search(src.window(src.line(m.end(1)), 40)):
            yield src.found("own-py-allfields", m.end(1))
    for call in src.calls(_PY_WRITE) if "**" in src.bare else ():
        for a, b in call.args:
            text = src.bare[a:b].strip()
            if not text.startswith("**"):
                continue
            star = a + src.bare[a:b].index("**") + 2
            name = src.bare[star:b].strip()
            taken_out = re.compile(rf"(?<![\w.]){re.escape(name)}\.pop\(|del\s+{re.escape(name)}\[")
            if taken_out.search(src.window(src.line(a), 40)):
                continue  # fields a visitor may not set are removed first: the author's list
            if RAW["python"].fullmatch(name) and (origin := src.dirty(star, b, None, _PY_BODY)):
                yield src.found("own-py-massassign", call.start, origin)
                break
    if MONGO["python"].search(src.clean):
        for call in src.calls(_PY_INSERT):
            for a, b in call.args[:2]:
                text = src.bare[a:b].strip()
                if RAW["python"].fullmatch(text) and (origin := src.dirty(a, b, None, PY_JSON)):
                    yield src.found("own-py-massassign", call.start, origin)
                    break
    for m in _PY_SETATTR.finditer(src.bare):
        body = src.window(src.line(m.end()), 0, 4)
        key = re.escape(m.group(1))
        if re.search(rf"setattr\s*\([^,\n]+,\s*{key}\b", body) and (
            origin := src.dirty(m.start(2), m.end(2), None, _PY_BODY)
        ):
            yield src.found("own-py-massassign", m.start(), origin)


# --- archive entries written under their own names --------------------------------------------

_JS_ZIP = re.compile(
    r"unzipper|adm-zip|AdmZip|yauzl|node-stream-zip|StreamZip|jszip|JSZip|tar-stream"
)
_JS_ENTRY = re.compile(
    r"(?<![\w$])[\w$]+\s*\.\s*(?:entryName|fileName)\b"
    r"|(?<![\w$])\w*(?:[Ee]ntry|[Hh]eader)\w*\s*\.\s*(?:path|name)\b"
)
_JS_WRITE_FILE = re.compile(
    r"(?<![\w$])(?:createWriteStream|writeFile|writeFileSync|mkdirSync|mkdir|outputFile"
    r"|outputFileSync)\s*\("
)
_ZIP_GUARD = re.compile(
    r"startsWith\s*\(|start_with\?|startswith\s*\(|\.\s*relative\s*\(|['\"]\.\.[/'\"]|basename"
    r"|isAbsolute|is_relative_to|commonpath|realpath|abspath|\.resolve\s*\(\s*\)|secure_filename"
    r"|cleanpath|sanitize"
)


def _entry_named(src: Source, span: Span, entry: re.Pattern[str]) -> bool:
    text = src.bare[span[0] : span[1]]
    if entry.search(text):
        return True
    for name in re.findall(r"(?<![\w$.])[A-Za-z_$][\w$]*", text)[:4]:
        for _, a, b, _ in src.assignments(name, span[0])[:1]:
            if entry.search(src.bare[a:b]):
                return True
    return False


def _js_zipslip(src: Source) -> Iterator[Found]:
    if not _JS_ZIP.search(src.clean):
        return
    for call in src.calls(_JS_WRITE_FILE):
        if not call.args or not _entry_named(src, call.args[0], _JS_ENTRY):
            continue
        if not _ZIP_GUARD.search(src.window(src.line(call.start), 15, 3, clean=True)):
            yield src.found("own-js-zipslip", call.start)


_PY_MEMBERS = re.compile(
    r"(?m)^[ \t]*for\s+(\w+)\s+in\s+[\w.]+\s*\.\s*(?:namelist|infolist|getmembers|getnames)"
    r"\s*\(\s*\)\s*:"
)
_PY_ZIP_OPEN = re.compile(
    r"(?<![\w])(?:zipfile\s*\.\s*)?ZipFile\s*\(|shutil\s*\.\s*unpack_archive\s*\("
)


def _py_zip(src: Source) -> Iterator[Found]:
    for m in _PY_MEMBERS.finditer(src.bare):
        line = src.line(m.start())
        name = re.escape(m.group(1))
        joined = re.search(
            rf"(?:os\.path\.join|Path)\s*\([^\n]*\b{name}\b|/\s*{name}\b", src.window(line, 0, 15)
        )
        body = src.window(line, 0, 15, clean=True)
        writes = re.search(r"open\s*\(|write|copyfileobj|makedirs", body)
        if joined and writes and not _ZIP_GUARD.search(body):
            yield src.found("own-py-zipslip", m.start())
    if ".extractall" not in src.bare and "unpack_archive" not in src.bare:
        return
    for call in src.calls(_PY_ZIP_OPEN):
        if call.args and (origin := src.dirty(*call.args[0])):
            yield src.found("own-py-unzip", call.start, origin)


_RB_JOIN = re.compile(r"File\s*\.\s*join\s*\([^)\n]*\b\w+\s*\.\s*name\b[^)\n]*\)")


def _rb_zipslip(src: Source) -> Iterator[Found]:
    if "Zip::" not in src.bare:
        return
    for m in _RB_JOIN.finditer(src.bare):
        around = src.window(src.line(m.start()), 8, 8, clean=True)
        writes = re.search(r"\.\s*extract\b|File\s*\.\s*(?:open|write)|copy_stream", around)
        if writes and not _ZIP_GUARD.search(around):
            yield src.found("own-rb-zipslip", m.start())


_PHP_ZIP_OPEN = re.compile(r"->\s*open\s*\(")
_PHP_EXTRACT = re.compile(r"->\s*extractTo\s*\(")
_PHP_LISTED = re.compile(r"getNameIndex|statIndex|locateName")


def _php_unzip(src: Source) -> Iterator[Found]:
    if "ZipArchive" not in src.bare or _PHP_LISTED.search(src.bare):
        return
    origin = next(
        (o for c in src.calls(_PHP_ZIP_OPEN) if c.args and (o := src.dirty(*c.args[0]))), 0
    )
    if origin:
        for m in _PHP_EXTRACT.finditer(src.bare):
            yield src.found("own-php-unzip", m.start(), origin)


MODULE = Module(
    checks={
        "python": (_py_massassign, _py_zip),
        "js": (_js_massassign, _js_zipslip),
        "ruby": (_rb_massassign, _rb_zipslip),
        "php": (_php_massassign, _php_unzip),
    },
    words={
        "python": r"__all__|\*\*|setattr|insert_one|replace_one|namelist|infolist|getmembers"
        r"|getnames|ZipFile|unpack_archive",
        "js": r"\.\s*body\b|entryName|fileName|[Ee]ntry|[Hh]eader",
        "ruby": r"params|permit|Zip::",
        "php": r"guarded|create|update|fill|insert|make|extractTo",
    },
    after=_php_settle,
)

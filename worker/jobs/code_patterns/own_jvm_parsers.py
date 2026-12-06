"""Line rules the Scala and Groovy modules share for the JVM's parsers: an XML parser left able to
load outside entities (a JAXP factory with no hardening in the file, scala-xml 1.x's XML.load,
Groovy's XmlParser/XmlSlurper told to accept a DOCTYPE), Jackson set to build any class a JSON
text names (default typing), XPath query text with a value pasted in, archive entries written
under their own names (zip slip) and SnakeYAML's full constructor. Also the reader of the
build file nearest to a source file (build.sbt, build.gradle, application.properties), for the
rules that depend on a library's version. Written from the JDK, scala-xml, Groovy and Jackson
docs (links beside each rule); none comes from another scanner's rule set. Text is only read.
Uses: re, posixpath, .own_follow (Source, Found), .own_more_read (pasted, own_part).
Used by: worker.jobs.code_patterns.own_scala, .own_groovy.
"""

import posixpath
import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_more_read import pasted

MAX_UP = 14  # folders looked up from a source file for its build file
BUILD_BYTES = 200_000

# --- an XML parser that loads outside entities ---------------------------------------------------
# https://docs.oracle.com/en/java/javase/21/docs/api/java.xml/module-summary.html (JAXP: the
# factories resolve DTDs and external entities unless told not to) and the JAXP security guide's
# features (disallow-doctype-decl, external-general-entities, ACCESS_EXTERNAL_DTD,
# IS_SUPPORTING_EXTERNAL_ENTITIES, SUPPORT_DTD).

_FACTORY = re.compile(
    r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\s*\.\s*"
    r"(?:newInstance|newFactory|newDefaultInstance|newDefaultFactory)\b"
    r"|\bXMLReaderFactory\s*\.\s*createXMLReader\b|\bnew\s+(?:SAXReader|SAXBuilder)\s*\("
)
_PARSE = re.compile(
    r"\.\s*(?:parse|newSAXParser|newDocumentBuilder|createXMLStreamReader|createXMLEventReader"
    r"|getXMLReader|build|read)\b"
)
# Read from the text with strings: the features are named by their URIs.
_HARDENED = re.compile(
    r"disallow-doctype-decl|external-general-entities|external-parameter-entities"
    r"|load-external-dtd|ACCESS_EXTERNAL_(?:DTD|SCHEMA)|FEATURE_SECURE_PROCESSING"
    r"|secure-processing|IS_SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD|setExpandEntityReferences"
    r"|isSupportingExternalEntities|setEntityResolver|XMLResolver|setXIncludeAware"
)
# Groovy's own parsers: https://docs.groovy-lang.org/latest/html/api/groovy/xml/XmlSlurper.html
# (the third argument, allowDocTypeDeclaration, is false by default) and setFeature on them.
_GROOVY_DOCTYPE = re.compile(
    r"\bnew\s+(?:groovy\s*\.\s*(?:util|xml)\s*\.\s*)?(?:XmlParser|XmlSlurper)\s*"
    r"\(\s*(?:true|false)\s*,\s*(?:true|false)\s*,\s*true\s*\)"
)
_GROOVY_PARSE = re.compile(r"\.\s*parse(?:Text)?\s*\(\s*[^)\s]")  # given something to read
_DOCTYPE_ON = re.compile(
    r"setFeature\s*\(\s*['\"]http://apache\.org/xml/features/disallow-doctype-decl['\"]\s*,"
    r"\s*false\s*\)"
)
# scala-xml: https://github.com/scala/scala-xml (2.x makes the default parser refuse a DOCTYPE;
# 1.x and the copy bundled with Scala 2.10 and older do not).
_SCALA_XML = re.compile(
    r"(?<![\w.])(?:scala\s*\.\s*xml\s*\.\s*)?XML\s*\.\s*(?:loadString|load|loadFile)\s*\("
)
_WRITTEN = re.compile(r"\s*\"[^\"\n]*\"\s*")
_SCALA_XML_VERSION = re.compile(r"\"scala-xml\"\s*%\s*\"(\d+)\.")
_SCALA_VERSION = re.compile(r"scalaVersion\s*:?=\s*\"2\.(\d+)\.")


def build_text(src: Source, names: tuple[str, ...]) -> str:
    """The first of the named build files found in the source file's folder or a folder above
    it, read through the repo ("" when there is none or no repo is known)."""
    if src.repo is None:
        return ""
    folder = posixpath.dirname(src.rel)
    for _ in range(MAX_UP):
        for name in names:
            text = src.repo.read(posixpath.join(folder, name) if folder else name, BUILD_BYTES)
            if text:
                return text
        if not folder:
            break
        folder = posixpath.dirname(folder)
    return ""


def _old_scala_xml(src: Source) -> bool:
    """Whether the build pins scala-xml 1.x, or (naming none) builds for Scala 2.10 to 2.12,
    whose usual scala-xml is 1.x."""
    text = build_text(src, ("build.sbt",))
    if m := _SCALA_XML_VERSION.search(text):
        return int(m.group(1)) < 2
    m = _SCALA_VERSION.search(text)
    return bool(m and int(m.group(1)) <= 12)


def xxe(src: Source, rule: str) -> Iterator[Found]:
    """A JAXP factory made in a file that never hardens one and parses with it; Groovy's parsers
    told to accept a DOCTYPE; scala-xml 1.x's XML.load* of anything but a written string."""
    if not _HARDENED.search(src.clean):
        # Parsed here, or made as a shared member (a val other files parse with).
        parses = _PARSE.search(src.bare)
        for m in _FACTORY.finditer(src.bare):
            before = src.bare[max(0, m.start() - 80) : m.start()]
            shared = re.search(r"\b(?:val|def|var|static|final)\s+\w+\s*=\s*$", before)
            if parses or shared:
                yield src.found(rule, m.start())
    if src.lang == "groovy" and _GROOVY_PARSE.search(src.bare):
        for m in _GROOVY_DOCTYPE.finditer(src.bare):
            yield src.found(rule, m.start())
        for m in _DOCTYPE_ON.finditer(src.clean):
            if src.is_code(m.start()):
                yield src.found(rule, m.start())
    scala_xml = src.lang == "scala" and "withSAXParser" not in src.bare
    if scala_xml and _SCALA_XML.search(src.bare) and _old_scala_xml(src):
        for call in src.calls(_SCALA_XML):
            written = call.args and _WRITTEN.fullmatch(src.clean, *call.args[0])
            if call.args and not written:
                yield src.found(rule, call.start)


# --- Jackson default typing ----------------------------------------------------------------------
# https://github.com/FasterXML/jackson-docs/wiki/JacksonPolymorphicDeserialization :
# enableDefaultTyping (deprecated in 2.10) lets the JSON name the class to build;
# activateDefaultTyping with LaissezFaireSubTypeValidator does the same.

_DEFAULT_TYPING = re.compile(
    r"\.\s*enableDefaultTyping(?:AsProperty)?\b"
    r"|\.\s*activateDefaultTyping(?:AsProperty)?\s*\(\s*(?:new\s+)?LaissezFaireSubTypeValidator"
    r"|\bLaissezFaireSubTypeValidator\s*\.\s*instance\b[^\n]*\bactivateDefaultTyping"
)


def jackson(src: Source, rule: str) -> Iterator[Found]:
    for m in _DEFAULT_TYPING.finditer(src.bare):
        yield src.found(rule, m.start())


# --- archive entries written under their own names -----------------------------------------------
# java.util.zip.ZipEntry.getName and commons-compress' ArchiveEntry.getName hand back the name
# the archive's author chose ("../../etc/x" included); resolved against the target folder with
# no check that the result stays inside it, the entry is written anywhere.

_ARCHIVE = re.compile(
    r"\b(?:ZipEntry|ZipInputStream|ZipFile|getNextEntry|TarArchive\w*|ArchiveEntry|JarEntry)\b"
)
# The name of an archive entry (entry.getName, zipEntry.getName(), ze.getName), not of a File.
_ENTRY_NAME = r"(?i:\w*entry\w*|ze|je|te)\s*\.\s*getName\b(?:\s*\(\s*\))?"
_JOIN_ENTRY = re.compile(
    rf"\.\s*resolve\s*\(\s*(?P<a>{_ENTRY_NAME})\s*\)"
    rf"|\bnew\s+File\s*\(\s*[^,()]+,\s*(?P<b>{_ENTRY_NAME}|[a-z]\w*)\s*\)"
)
_LAST_PART = re.compile(r"\s*\.\s*(?:getFileName|toFile\s*\(\s*\)\s*\.\s*getName)\b")
_CONTAINED = re.compile(
    r"\.\s*startsWith\s*\(|getCanonicalPath|toRealPath|isInsideDirectory|\.\.\s*['\"]|['\"]\.\.['\"]"
)


def zipslip(src: Source, rule: str) -> Iterator[Found]:
    if not _ARCHIVE.search(src.bare):
        return
    for m in _JOIN_ENTRY.finditer(src.bare):
        if _CONTAINED.search(src.window(src.line(m.start()), 15, 15, clean=True)):
            continue  # the path is checked to stay inside the folder near by
        if _LAST_PART.match(src.bare, m.end()):
            continue  # only the last part of the name is kept
        name = m.group("b")
        if name and not re.search(r"getName", name):
            # new File(dir, name): only when the name was given an entry's name just above.
            given = re.search(
                rf"(?<![\w.]){re.escape(name)}\s*=\s*{_ENTRY_NAME}",
                src.window(src.line(m.start()), 12, 0),
            )
            if not given:
                continue
        yield src.found(rule, m.start())


# --- YAML loaded with SnakeYAML's full constructor -----------------------------------------------
# https://bitbucket.org/snakeyaml/snakeyaml/wiki/Documentation : new Yaml() before 2.0 builds any
# Java class a !! tag names; SafeConstructor builds only plain values.

_YAML_NEW = re.compile(r"\bnew\s+Yaml\s*\(\s*(?:new\s+Constructor\s*\([^()]*\)\s*)?\)")
_YAML_LOAD = re.compile(r"\.\s*load(?:As|All)?\s*(?:\[[^\]\n]*\]\s*)?\(")
# The version the build names: org.yaml:snakeyaml:1.25, "snakeyaml" % "1.33", or Maven's
# <artifactId>snakeyaml</artifactId><version>1.30</version>.
_SNAKEYAML = re.compile(
    r"snakeyaml['\"]?\s*(?:[:%,]|</artifactId>)\s*(?:<version>|['\"]|version\s*:\s*['\"])?\s*(\d+)\."
)


def yaml(src: Source, rule: str) -> Iterator[Found]:
    """new Yaml() with a load, in a project whose build names SnakeYAML 1.x (2.0 refuses global
    tags by default; an unknown version is left alone)."""
    if "SafeConstructor" in src.bare or not _YAML_LOAD.search(src.bare):
        return
    news = list(_YAML_NEW.finditer(src.bare))
    if not news:
        return
    version = _SNAKEYAML.search(build_text(src, ("build.gradle", "build.sbt", "pom.xml")))
    if version and int(version.group(1)) < 2:
        for m in news:
            yield src.found(rule, m.start())


# --- XPath text with a value pasted in -----------------------------------------------------------
# https://docs.oracle.com/en/java/javase/21/docs/api/java.xml/javax/xml/xpath/XPath.html
# (evaluate and compile take the expression first), Play's play.libs.XPath (selectText,
# selectNode, selectNodes), dom4j's selectNodes/selectSingleNode, Groovy and Java alike.

_XPATH = re.compile(
    r"(?<![\w$])(?:XPath\s*\.\s*(?:selectText|selectNodes?|selectSingleNode)"
    r"|(?i:\w*xpath\w*)\s*\.\s*(?:evaluate|compile|selectNodes|selectSingleNode|selectText))\s*\("
    r"|\.\s*newXPath\s*\(\s*\)\s*\.\s*(?:evaluate|compile)\s*\("
)


def xpath(src: Source, rule: str) -> Iterator[Found]:
    for call in src.calls(_XPATH):
        if call.args and pasted(src, *call.args[0]):
            yield src.found(rule, call.start)


WORDS = (
    r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|XMLReaderFactory|SAXReader"
    r"|SAXBuilder|XmlParser|XmlSlurper|disallow-doctype-decl|XML|DefaultTyping|XPath|xpath"
    r"|ZipEntry|getNextEntry|ArchiveEntry|JarEntry|Yaml"
)


def all_rules(src: Source, lang: str) -> Iterator[Found]:
    """Every rule here, under the language's own rule ids (own-<lang>-xxe and the others)."""
    yield from xxe(src, f"own-{lang}-xxe")
    yield from jackson(src, f"own-{lang}-jackson")
    yield from xpath(src, f"own-{lang}-xpath")
    yield from zipslip(src, f"own-{lang}-zipslip")
    yield from yaml(src, f"own-{lang}-yaml")

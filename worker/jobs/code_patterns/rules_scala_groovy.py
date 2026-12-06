"""The rules added for Scala, Groovy and their views (Twirl, GSP) in the accuracy round of
2026-11-22, as the code pattern scan files them: the JVM parser rules (own_jvm_parsers), Scala
sign-in cookies, Twirl and GSP views (own_twirl, own_gsp), Groovy SSRF, a Grails template codec
switched off, and Grails 2 HQL. Existing categories and codes only.
Uses: core.findings, .rule_kinds. Used by: worker.jobs.code_patterns.rules_own.
"""

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import Rule

MEDIUM, INFO = Severity.medium, Severity.info

_XXE = "XML parser left able to load outside entities (DOCTYPE allowed)"
_XXE_FIX = (
    "Refuse a DOCTYPE on the parser before it reads anything: "
    'factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) for the '
    "JAXP factories, scala-xml 2 or a parser made that way for XML.load, and the default "
    "(false) third argument for Groovy's XmlParser and XmlSlurper."
)
_JACKSON = "JSON reader set to build any class the text names (Jackson default typing)"
_JACKSON_FIX = (
    "Remove enableDefaultTyping. Where a field must hold several types, list them with "
    "@JsonSubTypes, or give activateDefaultTyping a validator that allows only your own classes."
)
_XPATH = "XPath query text with a value pasted in"
_XPATH_FIX = (
    "Keep the XPath expression fixed and pass the value as a variable "
    "(XPath.setXPathVariableResolver, $name in the expression), or check it against a list."
)
_CODEC = "Page templates set to print values without escaping (Grails codec none)"
_CODEC_FIX = (
    "Set grails.views.default.codec and the gsp codecs expression and scriptlet to 'html', "
    "and mark only the HTML you made yourself with raw()."
)

SCALA_GROOVY_OWN: dict[str, Rule] = {
    **{f"own-{lang}-xxe": Rule("xxe", MEDIUM, _XXE, _XXE_FIX) for lang in ("scala", "groovy")},
    **{
        f"own-{lang}-jackson": Rule("exec", MEDIUM, _JACKSON, _JACKSON_FIX)
        for lang in ("scala", "groovy")
    },
    **{
        f"own-{lang}-xpath": Rule("other", MEDIUM, _XPATH, _XPATH_FIX)
        for lang in ("scala", "groovy")
    },
    **{
        f"own-{lang}-zipslip": Rule(
            "archive", MEDIUM, "Archive entries written to disk under their own names, unchecked"
        )
        for lang in ("scala", "groovy")
    },
    **{
        f"own-{lang}-yaml": Rule(
            "exec",
            MEDIUM,
            "YAML read with SnakeYAML's full constructor (builds any class a tag names)",
            "Read YAML with new Yaml(new SafeConstructor(new LoaderOptions())), or move to "
            "SnakeYAML 2, whose default refuses global tags.",
        )
        for lang in ("scala", "groovy")
    },
    "own-groovy-template": Rule(
        "template",
        MEDIUM,
        "Text compiled as a Groovy template (createTemplate) that is not a file of the app's own",
        "Keep templates in the app's own files and hand the uploaded or stored text in as a "
        "value of the model, never as the template.",
    ),
    "own-groovy-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-groovy-random": Rule(
        "random", MEDIUM, "Guessable random generator used to make a token, a password or a key"
    ),
    "own-scala-cookie": Rule(
        "cookie", MEDIUM, "Sign-in or session cookie made with HttpOnly or Secure switched off"
    ),
    # Twirl views (own_twirl.py): @Html(...) of request data read in the view or handed in by
    # the controller.
    "own-scala-twirl-xss": Rule(
        "xss", MEDIUM, "Request data printed into a page without escaping (@Html, raw)"
    ),
    # GSP views (own_gsp.py).
    "own-groovy-gsp-xss": Rule(
        "xss", MEDIUM, "Request data printed into a page without escaping (raw, encodeAsRaw)"
    ),
    "own-groovy-gsp-xss-value": Rule(
        "xss", INFO, "A stored value printed into a page without escaping (raw, encodeAsRaw)"
    ),
    "own-groovy-gsp-xss-dom": Rule(
        "xss", MEDIUM, "The page's own address written into the page as HTML by its script"
    ),
    "own-groovy-codec-off": Rule("xss", MEDIUM, _CODEC, _CODEC_FIX),
    "own-groovy-ssrf": Rule(
        "ssrf", MEDIUM, "Request data followed into the address of an outgoing request"
    ),
    "own-groovy-ssrf-input": Rule(
        "ssrf", INFO, "Outgoing request to an address the script is handed (argument, environment)"
    ),
    "own-groovy-hql-gstring": Rule(
        "sql",
        MEDIUM,
        "Request data pasted into HQL by a GString (Grails 2 / GORM 5 and older do not bind it)",
        "Pass the values as query parameters: User.find('from User where email = :email', "
        "[email: params.email]), or use a where query or dynamic finder.",
    ),
}

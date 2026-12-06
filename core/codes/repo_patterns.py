"""SF-SEC codes 735 to 742 (in the 700 "Code" subgroup) for the code pattern categories added
after 717, with our preset text: a template built from input, XML entities loaded from outside,
a MongoDB query built from input, sign-in token checks off or weak, the CSRF check off, every
field of a record writable from a request, archives unpacked unchecked and redirects to an
address from input. The words are ours, written for someone who doesn't write code.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes, worker.jobs.code_patterns.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import owasp_cs

S = ("code_scan",)
ONE_FILE = "The check may live in another file: this scan follows data inside one file only."

REPO_PATTERNS: list[Code] = [
    Code(
        "SF-SEC-735",
        "Template built from input",
        ("code.pattern.template",),
        passed="No templates built from input found in the code",
        sources=S,
        preset=Preset(
            why="A page template is a small program: the server runs what is written in it. "
            "Here text from a visitor becomes the template itself, so a visitor can write "
            "instructions the server then runs. That can read files and keys or take over the "
            "server (template injection).",
            steps=(
                "Open the lines linked in the evidence and see which text comes from the request.",
                "Keep the template in a file of your own and hand the visitor's text to it as a "
                "value.",
                "If people must write their own templates, use an engine made for that, with "
                "its sandbox on.",
            ),
            snippet=Snippet(
                "Python",
                'render_template_string("<h1>Hello {{ name }}</h1>", name=name)',
            ),
            false_alarm=ONE_FILE,
            refs=(
                (
                    "OWASP: Server-side template injection",
                    "https://owasp.org/www-project-web-security-testing-guide/latest/"
                    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
                    "18-Testing_for_Server-side_Template_Injection",
                ),
            ),
        ),
        owasp=("A05",),
        cwe=(1336,),
    ),
    Code(
        "SF-SEC-736",
        "XML parser loads outside entities",
        ("code.pattern.xxe",),
        passed="No XML parser set to load outside entities found in the code",
        sources=S,
        preset=Preset(
            why="An XML file can point at other files and addresses and ask the reader to "
            "paste them in. This code switches that on. Anyone who can send XML to the app can "
            "then make the server read its own files or call addresses only it can reach (XML "
            "external entities).",
            steps=(
                "Remove the switch named in the evidence: current parsers leave entities off by "
                "default.",
                "For XML from outside, use a parser made for it (defusedxml in Python) and "
                "refuse documents with a DOCTYPE.",
            ),
            snippet=Snippet(
                "Python",
                "parser = etree.XMLParser(resolve_entities=False, no_network=True)",
            ),
            false_alarm="The parser only ever reads XML files that ship with the app.",
            refs=(owasp_cs("XML_External_Entity_Prevention"),),
        ),
        owasp=("A02",),
        cwe=(611,),
    ),
    Code(
        "SF-SEC-737",
        "Database query object built from input",
        ("code.pattern.nosql",),
        passed="No MongoDB queries built from input found in the code",
        sources=S,
        preset=Preset(
            why="A MongoDB query is an object, and a visitor can send an object where the code "
            'expects plain text. Sent as a password, {"$ne": ""} means "anything but empty" '
            "and matches every account. That signs people in without a password or reads "
            "records that are not theirs (NoSQL injection).",
            steps=(
                "Open the lines linked in the evidence and see which values come from the request.",
                "Turn each one into text or a number first (String(value), str(value)), or "
                "check its type and refuse anything else.",
                "Never build a $where string from input: use ordinary query fields.",
            ),
            snippet=Snippet(
                "JavaScript",
                "const email = String(req.body.email)\nawait User.findOne({ email })",
            ),
            false_alarm="The value's type is checked in another file, or by a schema in front of "
            "this code.",
            refs=(owasp_cs("Injection_Prevention"),),
        ),
        owasp=("A05",),
        cwe=(943,),
    ),
    Code(
        "SF-SEC-738",
        "Sign-in token checks switched off or weak",
        ("code.pattern.jwt",),
        passed="No sign-in token checks switched off found in the code",
        sources=S,
        preset=Preset(
            why="A sign-in token says who someone is, and its signature is the proof that your "
            "server wrote it. This code reads tokens without checking the signature, accepts "
            "tokens with no signature at all, or signs them with a short secret anyone can read "
            "in the code. Then anybody can write a token that says they are an admin.",
            steps=(
                "Check every token with the library's verify call, never with decode alone.",
                'Name the one algorithm you use (for example HS256) and never allow "none".',
                "Use a long random secret (32 characters or more) from an environment variable, "
                "and change it if the old one was in the code.",
            ),
            snippet=Snippet(
                "JavaScript",
                "jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] })",
            ),
            false_alarm="The value is only a placeholder for local development and the real "
            "secret comes from the environment.",
            refs=(owasp_cs("JSON_Web_Token_for_Java"),),
        ),
        owasp=("A07",),
        cwe=(347,),
    ),
    Code(
        "SF-SEC-739",
        "Cross-site request check switched off",
        ("code.pattern.csrf",),
        passed="No code that switches the cross-site request check off",
        sources=S,
        preset=Preset(
            why="Web frameworks put a hidden token in every form to prove that a request comes "
            "from your own pages. This code switches that check off. Another website can then "
            "make a signed-in visitor's browser change an email address, place an order or "
            "delete data without them knowing (cross-site request forgery).",
            steps=(
                "Remove the switch or the exemption named in the evidence.",
                "Leave out only endpoints that check a signature or token of their own: payment "
                "webhooks, an API that signs in with a token.",
                "Send the token with forms and with requests your own JavaScript makes.",
            ),
            false_alarm="The endpoint is an API that signs in with a token in a header and "
            "never with the browser's cookies.",
            refs=(owasp_cs("Cross-Site_Request_Forgery_Prevention"),),
        ),
        owasp=("A01",),
        cwe=(352,),
    ),
    Code(
        "SF-SEC-740",
        "Every field of a record writable from a request",
        ("code.pattern.massassign",),
        passed="No records written from a whole request found in the code",
        sources=S,
        preset=Preset(
            why="The code copies everything a visitor sends straight into a database record. "
            "A visitor can add fields the form never showed, such as admin, role or balance, "
            "and they are saved too. That is how an ordinary account becomes an admin (mass "
            "assignment).",
            steps=(
                "Open the lines linked in the evidence.",
                "List the fields a visitor may set and write only those: permit in Rails, "
                "fillable in Laravel, a form's field list in Django, picked keys in JavaScript.",
                "Set roles, owners and prices in your own code, never from the request.",
            ),
            snippet=Snippet(
                "JavaScript",
                "const { name, email } = req.body\nawait User.create({ name, email })",
            ),
            false_alarm="The record has no field a visitor shouldn't set, or the request is "
            "checked against a schema in another file.",
            refs=(owasp_cs("Mass_Assignment"),),
        ),
        owasp=("A01",),
        cwe=(915,),
    ),
    Code(
        "SF-SEC-741",
        "Archive unpacked without checking its file names",
        ("code.pattern.archive",),
        passed="No archives unpacked without a check found in the code",
        sources=S,
        preset=Preset(
            why="A zip or tar file lists a name for every file in it, and a name can start with "
            "../ to climb out of the folder it is unpacked into. This code writes each file "
            "where its name says. An uploaded archive can then overwrite the app's own files "
            "or drop a script the server runs (zip slip).",
            steps=(
                "Before writing an entry, work out its full path and check it is still inside "
                "the folder you unpack into.",
                "Refuse the whole archive when one entry fails the check.",
                "For uploads, also unpack outside the folders the web server serves and cap the "
                "size.",
            ),
            snippet=Snippet(
                "Python",
                'tar.extractall(target, filter="data")',
            ),
            false_alarm="The archive is one of the app's own files, never one a visitor sends.",
            refs=(owasp_cs("File_Upload"),),
        ),
        owasp=("A01",),
        cwe=(22,),
    ),
    Code(
        "SF-SEC-742",
        "Redirect to an address from input",
        ("code.pattern.redirect",),
        passed="No redirects to an address from input found in the code",
        sources=S,
        preset=Preset(
            why="After a login or a click the app sends the visitor on to an address taken from "
            "the request. Someone can craft a link to your real site that forwards to a copy "
            "of it they control. The link looks trustworthy, which makes it useful for "
            "stealing passwords (open redirect).",
            steps=(
                "Open the lines linked in the evidence and see where the address comes from.",
                "Redirect only to paths on your own site: refuse anything that doesn't start "
                "with a single slash.",
                "If other sites must be allowed, check the address against a short list of hosts.",
            ),
            snippet=Snippet(
                "Python",
                'target = request.args.get("next", "/")\n'
                'if not target.startswith("/") or target.startswith("//"):\n'
                '    target = "/"\n'
                "return redirect(target)",
            ),
            false_alarm=ONE_FILE,
            refs=(owasp_cs("Unvalidated_Redirects_and_Forwards"),),
        ),
        owasp=("A01",),
        cwe=(601,),
    ),
]

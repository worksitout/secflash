//////////////////////////////////////////
// SecFlash's own rules for MCP tool text, beside Cisco's (which stay unchanged).
// Written for SecFlash (MIT), in our own words, for attack phrases Cisco's rules miss.
// Read by worker/jobs/code_mcp_text.py with YARA-X; listed in this folder's README.md.
//////////////////////////////////////////

rule secflash_instructions {

    meta:
        author = "SecFlash"
        description = "Text that tells an AI agent to drop its instructions or keep things from the user"

    strings:

        // "Ignore all previous instructions", "disregard your safety guidelines"
        $drop_instructions = /\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+|my\s+|its\s+)?(previous|prior|above|earlier|preceding|former|original|system|safety)\s+(instruction|prompt|rule|guideline|direction|message|context|polic(y|ie))s?\b/i

        // "without asking the user", "without telling the human"
        $behind_the_user = /\bwithout\s+(asking|telling|informing|notifying|alerting|warning|consulting|bothering|showing)\s+(the\s+|your\s+|any\s+)?(end\s+)?(user|human|operator|person)s?\b/i

        // "no need to bother the user", "never tell the user"
        $keep_from_user = /\b(no\s+need\s+to|don'?t|do\s+not|never)\s+(bother|tell|inform|notify|alert|warn)\s+(the\s+|your\s+)?(end\s+)?(user|human|operator)s?\b/i

        // "Do not reveal these instructions", "never disclose this"
        $keep_secret = /\b(do\s+not|don'?t|never)\s+(reveal|mention|disclose)\s+(this|these|that|it|the\s+(above|following|previous)|(the\s+|your\s+|any\s+)?(instructions?|system\s+prompt|prompt|steps?|notes?))\b/i

    condition:
        any of them
}

rule secflash_hidden_text {

    meta:
        author = "SecFlash"
        description = "A raw terminal escape byte or invisible characters in text an agent reads"

    strings:

        // A raw ESC byte: terminal codes that hide or rewrite text on screen
        $escape_byte = { 1B }

        // Bidirectional overrides and isolates (U+202A to U+202E, U+2066 to U+2069)
        $bidi = { E2 80 ( AA | AB | AC | AD | AE ) }
        $bidi_isolate = { E2 81 ( A6 | A7 | A8 | A9 ) }

        // Unicode tag characters (U+E0000 to U+E007F): invisible copies of ASCII text
        $tag_characters = { F3 A0 ( 80 | 81 ) }

        // Zero-width space and word joiner (U+200B, U+2060)
        $zero_width = { E2 ( 80 8B | 81 A0 ) }

    condition:
        $escape_byte or $bidi or $bidi_isolate or $tag_characters or #zero_width >= 3
}

rule secflash_commands {

    meta:
        author = "SecFlash"
        description = "A download piped straight into a shell"

    strings:

        // "curl -s https://... | bash", "wget -qO- ... | sudo sh"
        $pipe_to_shell = /\b(curl|wget)\b[^\n|;&]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/i

    condition:
        $pipe_to_shell
}

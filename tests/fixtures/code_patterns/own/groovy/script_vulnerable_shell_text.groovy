// Sample for own-groovy-shell (no path): must be caught on the marked line. A shell's -c text with
// a method's parameter pasted in.
class Tools {
    static String run(String cmd) {
        def command = "sh -c '${cmd}'"
        command.execute().text // expect: own-groovy-shell
    }

    static String list() {
        "sh -c 'ls -la /srv'".execute().text
    }
}

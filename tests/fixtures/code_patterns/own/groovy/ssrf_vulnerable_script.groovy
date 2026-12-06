// Sample for own-groovy-ssrf-input: must be caught on the marked line. A script fetching the
// address it is handed in its environment (a note: whoever starts it sets that).
def target = System.getenv("STATUS_URL")
def status = new URL(target).text // expect: own-groovy-ssrf-input
println status

// Sample for own-groovy-pwhash and own-groovy-random: must be caught on the marked lines. MD5 on a
// password, and java.util.Random making a sign-in token.
import java.security.MessageDigest

class Accounts {
    static String hashPassword(String password) {
        def md = MessageDigest.getInstance('MD5') // expect: own-groovy-pwhash
        md.digest(password.bytes).encodeHex().toString()
    }

    static String newSessionToken() {
        def random = new Random() // expect: own-groovy-random
        random.nextLong().toString()
    }
}

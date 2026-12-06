// Sample for own-groovy-pwhash and own-groovy-random: must not be caught. MD5 as a file checksum,
// SecureRandom for a token, and Random for shuffling a list.
import java.security.MessageDigest
import java.security.SecureRandom

class Files {
    static String checksum(File file) {
        MessageDigest.getInstance('MD5').digest(file.bytes).encodeHex().toString()
    }

    static String newSessionToken() {
        new BigInteger(130, new SecureRandom()).toString(32)
    }

    static List shuffled(List items) {
        def random = new Random()
        items.toSorted { random.nextInt() }
    }
}

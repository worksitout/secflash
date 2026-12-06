// Sample for own-apex-pwhash, own-apex-random, own-apex-log-secret and the own-apex-secret
// sign-in check: must be caught on the marked lines.
public with sharing class LoginService {
    private static final String MASTER_PASSWORD = 'Winter2024!x'; // expect: own-apex-secret

    public static Boolean check(String userName, String password) {
        System.debug('login ' + userName);
        System.debug(password); // expect: own-apex-log-secret
        if (password == MASTER_PASSWORD) { // expect: own-apex-secret
            return true;
        }
        return password == 'letmein-now'; // expect: own-apex-secret
    }

    public static String storePassword(String password) {
        Blob digest = Crypto.generateDigest('MD5', Blob.valueOf(password)); // expect: own-apex-pwhash
        return EncodingUtil.convertToHex(digest);
    }

    public static String resetToken() {
        Integer token = Math.mod(DateTime.now().getTime().intValue(), 999999); // expect: own-apex-random
        return String.valueOf(token);
    }

    public static String newOtp() {
        return String.valueOf(Math.random()).substring(2, 8); // expect: own-apex-random
    }

    public static void logSession() {
        String sid = UserInfo.getSessionId();
        System.debug(LoggingLevel.INFO, sid);
        String sessionId = UserInfo.getSessionId();
        System.debug(sessionId); // expect: own-apex-log-secret
    }
}

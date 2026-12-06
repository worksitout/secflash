// Careful sample for own-apex-pwhash, own-apex-random, own-apex-log-secret and the own-apex-secret
// sign-in check: SHA-256 for a password, MD5 as a file checksum, the platform's secure numbers, a
// random pick for a sample, log lines without secrets, passwords compared with each other.
public with sharing class AccountTools {
    public static String storePassword(String password, Blob salt) {
        return EncodingUtil.base64Encode(Crypto.generateDigest('SHA-512', Blob.valueOf(password + salt)));
    }

    public static String fileChecksum(Blob body) {
        return EncodingUtil.convertToHex(Crypto.generateDigest('MD5', body));
    }

    public static String resetToken() {
        return EncodingUtil.convertToHex(Crypto.generateAesKey(128));
    }

    public static Integer sampleIndex(Integer size) {
        return Math.mod(Math.abs(Crypto.getRandomInteger()), size) + (Integer) Math.floor(Math.random());
    }

    public static Long elapsed(Long started) {
        return DateTime.now().getTime() - started;
    }

    public static Boolean confirm(String password, String passwordAgain) {
        System.debug('Password reset requested');
        System.debug(passwordPolicy());
        return password == passwordAgain && password == '';
    }

    private static String passwordPolicy() {
        return 'at least 12 characters';
    }
}

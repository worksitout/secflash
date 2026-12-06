// Sample: a vendored library. Written for SecFlash's tests.
#import <CommonCrypto/CommonCryptor.h>

void old_crypto(NSData *data) {
    CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionECBMode, "12345678", 8, NULL, data.bytes, 8, NULL, 0, NULL);
}

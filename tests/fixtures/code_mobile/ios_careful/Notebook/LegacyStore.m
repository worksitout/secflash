// Sample for the iOS rules in Objective-C, the careful twin: a setting in NSUserDefaults, a log
// line with no secret, FMDB with ? and arguments, AES with a key handed in, a test-only policy
// switch. Written for SecFlash's tests.
#import "LegacyStore.h"
#import <CommonCrypto/CommonCryptor.h>

@implementation LegacyStore

- (void)rememberTheme:(NSString *)theme password:(NSString *)password {
    [[NSUserDefaults standardUserDefaults] setObject:theme forKey:@"theme"];
    NSLog(@"theme set to %@, password of %lu characters", theme, (unsigned long)password.length);
}

- (void)deleteNotesOf:(NSString *)owner {
    [self.db executeUpdate:@"DELETE FROM notes WHERE owner = ?" withArgumentsInArray:@[owner]];
    [self.db executeQueryWithFormat:@"SELECT * FROM notes WHERE owner = %@", owner];
}

- (NSData *)seal:(NSData *)data key:(NSData *)key iv:(NSData *)iv {
    size_t moved = 0;
    NSMutableData *out = [NSMutableData dataWithLength:data.length + kCCBlockSizeAES128];
    CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key.bytes, key.length, iv.bytes,
            data.bytes, data.length, out.mutableBytes, out.length, &moved);
    return out;
}

- (void)configure {
#ifdef DEBUG
    self.manager.securityPolicy.allowInvalidCertificates = YES;
#endif
}

@end

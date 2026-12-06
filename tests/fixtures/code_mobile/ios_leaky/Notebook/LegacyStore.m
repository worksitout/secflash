// Sample for the iOS rules in Objective-C: a password in NSUserDefaults and the log, SQL from
// a format, DES in ECB mode with a key in the code, a loosened AFNetworking policy and a
// UIWebView. Written for SecFlash's tests.
#import "LegacyStore.h"
#import <CommonCrypto/CommonCryptor.h>
#import <sqlite3.h>

@implementation LegacyStore

- (void)rememberPassword:(NSString *)password forUser:(NSString *)user {
    [[NSUserDefaults standardUserDefaults] setObject:password forKey:@"password"];
    NSLog(@"Password: %@", password);
}

- (void)deleteNotesOf:(NSString *)owner {
    NSString *sql = [NSString stringWithFormat:@"DELETE FROM notes WHERE owner = '%@'", owner];
    sqlite3_exec(self.db, [sql UTF8String], NULL, NULL, NULL);
}

- (NSData *)scramble:(NSData *)data {
    size_t moved = 0;
    NSMutableData *out = [NSMutableData dataWithLength:data.length + 8];
    CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionECBMode, "k3y-k3y!", 8, NULL,
            data.bytes, data.length, out.mutableBytes, out.length, &moved);
    return out;
}

- (void)configure {
    self.manager.securityPolicy.allowInvalidCertificates = YES;
    self.helpView = [[UIWebView alloc] initWithFrame:CGRectZero];
}

@end

/*
 * Leaky sample: the vault's native library copies the unlock code into a fixed buffer with no
 * limit, and compares the typed key with one written here. Used by tests/test_code_mobile_android.py.
 */
#include <jni.h>
#include <string.h>

#define UNLOCK_KEY  "harbour-lights"
#define CODE_MAX    16

JNIEXPORT jint JNICALL Java_com_example_vault_Native_check(JNIEnv *env, jobject self, jstring jkey) {
    const char *key = (*env)->GetStringUTFChars(env, jkey, 0);
    return strncmp(UNLOCK_KEY, key, strlen(UNLOCK_KEY)) == 0;
}

JNIEXPORT jint JNICALL Java_com_example_vault_Native_open(JNIEnv *env, jobject self, jstring jcode) {
    const char *typed = (*env)->GetStringUTFChars(env, jcode, 0);
    char code[CODE_MAX];
    strcpy(code, typed);
    return code[0] == 'v';
}

/*
 * Careful sample: the unlock code is copied with a limit, and the key to compare with comes from
 * the Java side, not from this file. Used by tests/test_code_mobile_android.py.
 */
#include <jni.h>
#include <stdio.h>
#include <string.h>

#define CODE_MAX    16
#define GREETING    "welcome back"

JNIEXPORT jint JNICALL Java_com_example_vault_Native_check(JNIEnv *env, jobject self, jstring jkey, jstring jstored) {
    const char *key = (*env)->GetStringUTFChars(env, jkey, 0);
    const char *stored = (*env)->GetStringUTFChars(env, jstored, 0);
    return strcmp(stored, key) == 0;
}

JNIEXPORT jint JNICALL Java_com_example_vault_Native_open(JNIEnv *env, jobject self, jstring jcode) {
    const char *typed = (*env)->GetStringUTFChars(env, jcode, 0);
    char code[CODE_MAX];
    char note[CODE_MAX];
    snprintf(code, sizeof code, "%s", typed);
    strcpy(note, GREETING);
    return code[0] == 'v';
}

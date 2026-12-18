#include "rivet.h"
#include <jni.h>
#include <stdlib.h>

JNIEXPORT jboolean JNICALL Java_io_github_oyobbeb_rivet_Rivet_verify(
    JNIEnv *env, jclass cls, jbyteArray data, jbyteArray key, jbyteArray signature) {
    (void)cls;
    if (!data || !key || !signature ||
        (*env)->GetArrayLength(env, key) != 32 ||
        (*env)->GetArrayLength(env, signature) != 64) {
        return JNI_FALSE;
    }

    // Copy the arrays so concurrent Java writers cannot mutate Rust's slices.
    jbyte pk[32], sig[64];
    (*env)->GetByteArrayRegion(env, key, 0, 32, pk);
    if ((*env)->ExceptionCheck(env)) return JNI_FALSE;
    (*env)->GetByteArrayRegion(env, signature, 0, 64, sig);
    if ((*env)->ExceptionCheck(env)) return JNI_FALSE;

    jsize len = (*env)->GetArrayLength(env, data);
    jbyte *bytes = NULL;
    if (len > 0) {
        bytes = malloc((size_t)len);
        if (!bytes) return JNI_FALSE;
        (*env)->GetByteArrayRegion(env, data, 0, len, bytes);
    }
    jboolean valid = !(*env)->ExceptionCheck(env) &&
        rivet_verify_bytes_v1((const uint8_t *)bytes, (size_t)len,
                              (const uint8_t *)pk, sizeof pk,
                              (const uint8_t *)sig, sizeof sig) == 1;
    free(bytes);
    return valid;
}

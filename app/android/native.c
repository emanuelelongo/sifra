#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "sifra_core.h"

extern char *sifra_android_action(const char *, const char *, const char *, const char *, const char *);
extern char *sifra_android_cloud(const char *, const char *, SifraSession *, SifraPairing *, bool (*)(void *, const char *), void *);
extern SifraSession *sifra_android_clone_session(const SifraSession *);

static void wipe(void *buffer, size_t size) {
    volatile unsigned char *byte = buffer;
    while (size--) *byte++ = 0;
}

static char *read_text(JNIEnv *env, jbyteArray input) {
    jsize size = input ? (*env)->GetArrayLength(env, input) : 0;
    char *text = calloc((size_t)size + 1, 1);
    if (!text) return NULL;
    if (size) (*env)->GetByteArrayRegion(env, input, 0, size, (jbyte *)text);
    if (memchr(text, 0, size) || (*env)->ExceptionCheck(env)) {
        wipe(text, (size_t)size);
        free(text);
        return NULL;
    }
    return text;
}

static void clear_text(char *text) {
    if (!text) return;
    wipe(text, strlen(text));
    free(text);
}

static jbyteArray bytes(JNIEnv *env, const char *text) {
    jsize size = (jsize)strlen(text);
    jbyteArray result = (*env)->NewByteArray(env, size);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, size, (const jbyte *)text);
    return result;
}

struct BrowserContext { JNIEnv *env; jobject browser; };

static bool launch_browser(void *opaque, const char *url) {
    struct BrowserContext *context = opaque;
    JNIEnv *env = context->env;
    jclass type = (*env)->GetObjectClass(env, context->browser);
    if (!type) return false;
    jmethodID open = (*env)->GetMethodID(env, type, "open", "(Ljava/lang/String;)Z");
    jstring link = (*env)->NewStringUTF(env, url);
    return open && link && (*env)->CallBooleanMethod(env, context->browser, open, link) == JNI_TRUE;
}

JNIEXPORT jbyteArray JNICALL Java_com_sifra_vault_Core_cloud(
    JNIEnv *env, jclass type, jlong session, jlong pair, jbyteArray name, jbyteArray arguments, jobject browser) {
    char *op = read_text(env, name), *request = read_text(env, arguments);
    struct BrowserContext context = { env, browser };
    char *result = op && request ? sifra_android_cloud(op, request, (SifraSession *)(intptr_t)session,
        (SifraPairing *)(intptr_t)pair, browser ? launch_browser : NULL, &context) : NULL;
    jbyteArray output = result ? bytes(env, result) : bytes(env, "{\"ok\":false,\"error\":\"Invalid cloud request.\"}");
    if (result) {
        wipe(result, strlen(result));
        sifra_string_free(result);
    }
    clear_text(op);
    clear_text(request);
    return output;
}

JNIEXPORT jlong JNICALL Java_com_sifra_vault_Core_cloneSession(JNIEnv *env, jclass type, jlong session) {
    return (jlong)(intptr_t)sifra_android_clone_session((SifraSession *)(intptr_t)session);
}

JNIEXPORT jlong JNICALL Java_com_sifra_vault_Core_open(
    JNIEnv *env, jclass type, jbyteArray path, jbyteArray password, jbyteArray words) {
    char *p = read_text(env, path), *secret = read_text(env, password), *recovery = read_text(env, words);
    SifraSession *session = NULL;
    if (p && secret && recovery) {
        session = *recovery ? sifra_vault_recover(p, secret, recovery) : sifra_vault_unlock(p, secret);
    }
    clear_text(p);
    clear_text(secret);
    clear_text(recovery);
    return (jlong)(intptr_t)session;
}

JNIEXPORT void JNICALL Java_com_sifra_vault_Core_close(JNIEnv *env, jclass type, jlong session) {
    sifra_session_free((SifraSession *)(intptr_t)session);
}

JNIEXPORT jlong JNICALL Java_com_sifra_vault_Core_openWithKey(
    JNIEnv *env, jclass type, jbyteArray path, jbyteArray key, jbyteArray recovery) {
    char *file = read_text(env, path);
    char *words = recovery ? read_text(env, recovery) : NULL;
    uint8_t bytes[32] = {0};
    SifraSession *session = NULL;
    if (file && key && (*env)->GetArrayLength(env, key) == sizeof(bytes)) {
        (*env)->GetByteArrayRegion(env, key, 0, sizeof(bytes), (jbyte *)bytes);
        if (!(*env)->ExceptionCheck(env) && (!recovery || words)) session = sifra_unlock_with_device_key(file, bytes, sizeof(bytes), words);
    }
    wipe(bytes, sizeof(bytes));
    clear_text(file);
    clear_text(words);
    return (jlong)(intptr_t)session;
}

JNIEXPORT jlong JNICALL Java_com_sifra_vault_Core_pairStart(
    JNIEnv *env, jclass type, jbyteArray path, jlong now, jboolean xwing) {
    char *file = read_text(env, path);
    SifraPairing *pair = file ? sifra_pairing_start(file, (uint64_t)now, xwing) : NULL;
    clear_text(file);
    return (jlong)(intptr_t)pair;
}

JNIEXPORT void JNICALL Java_com_sifra_vault_Core_pairFree(JNIEnv *env, jclass type, jlong pair) {
    sifra_pairing_free((SifraPairing *)(intptr_t)pair);
}

JNIEXPORT jlong JNICALL Java_com_sifra_vault_Core_pairAccept(
    JNIEnv *env, jclass type, jlong pair, jbyteArray path, jbyteArray reply, jbyteArray password, jbyteArray key, jlong now) {
    char *file = read_text(env, path), *response = read_text(env, reply), *secret = read_text(env, password);
    SifraSession *session = NULL;
    if (file && response && secret) {
        if (key && (*env)->GetArrayLength(env, key) == 32) {
            uint8_t bytes[32] = {0};
            (*env)->GetByteArrayRegion(env, key, 0, sizeof(bytes), (jbyte *)bytes);
            if (!(*env)->ExceptionCheck(env)) session = sifra_pairing_accept_with_device_key(
                (SifraPairing *)(intptr_t)pair, file, response, bytes, sizeof(bytes), (uint64_t)now);
            wipe(bytes, sizeof(bytes));
        } else if (!key) session = sifra_pairing_accept((SifraPairing *)(intptr_t)pair, file, response, secret, (uint64_t)now);
    }
    clear_text(file);
    clear_text(response);
    clear_text(secret);
    return (jlong)(intptr_t)session;
}

JNIEXPORT jbyteArray JNICALL Java_com_sifra_vault_Core_call(
    JNIEnv *env, jclass type, jlong handle, jlong destination, jstring operation, jbyteArray first, jbyteArray second,
    jbyteArray third, jbyteArray fourth) {
    SifraSession *session = (SifraSession *)(intptr_t)handle;
    const char *op = (*env)->GetStringUTFChars(env, operation, NULL);
    if (!op) return NULL;
    char *a = read_text(env, first), *b = read_text(env, second);
    char *c = read_text(env, third), *d = read_text(env, fourth);
    char *result = NULL;
    jbyteArray output = NULL;
    if (a && b && c && d) {
        if (!strcmp(op, "configure")) {
            sifra_configure_key_file(a);
            output = bytes(env, "{\"ok\":true}");
        } else if (!strcmp(op, "error")) output = bytes(env, sifra_last_error());
        else if (!strcmp(op, "create")) result = sifra_vault_create(a, b, false, c);
        else if (!strcmp(op, "aboutAlgorithms")) result = sifra_about_algorithms();
        else if (!strcmp(op, "archiveKey")) result = sifra_device_unlock_key(a);
        else if (!strcmp(op, "archiveState")) result = sifra_archive_state();
        else if (!strcmp(op, "generateWords")) result = sifra_generate_recovery_words();
        else if (!strcmp(op, "validRecoveryQR")) output = bytes(env, sifra_valid_recovery_qr(a)
            ? "{\"ok\":true,\"data\":true}" : "{\"ok\":true,\"data\":false}");
        else if (!strcmp(op, "retarget")) result = sifra_vault_retarget(session, a);
        else if (!strcmp(op, "vaultProtection")) result = sifra_vault_protection(session);
        else if (!strcmp(op, "changeVaultProtection")) result = sifra_android_change_vault_protection(session, a, b);
        else if (!strcmp(op, "entries")) result = sifra_vault_refresh(session);
        else if (!strcmp(op, "pairRequest")) {
            result = sifra_pairing_request((SifraPairing *)(intptr_t)destination);
            if (result) output = bytes(env, result);
        }
        else if (!strcmp(op, "pairReply")) result = sifra_pairing_reply(session, a);
        else if (!strcmp(op, "blank")) result = sifra_entry_blank();
        else if (!strcmp(op, "duplicate")) result = sifra_entry_duplicate(a, strcmp(b, "fieldsOnly") != 0);
        else if (!strcmp(op, "move")) result = sifra_entry_move(session, (SifraSession *)(intptr_t)destination, a);
        else if (!strcmp(op, "moveEntries")) result = sifra_entries_move(session, (SifraSession *)(intptr_t)destination, a);
        else if (!strcmp(op, "save")) result = sifra_entry_save(session, a);
        else if (!strcmp(op, "delete")) result = sifra_entry_delete(session, a);
        else if (!strcmp(op, "deleteEntries")) result = sifra_entries_delete(session, a);
        else if (!strcmp(op, "trash")) result = sifra_trash_entries(session);
        else if (!strcmp(op, "restore")) result = sifra_trash_update(session, a, true);
        else if (!strcmp(op, "purge")) result = sifra_trash_update(session, a, false);
        else if (!strcmp(op, "format")) result = sifra_nerd_format(a);
        else if (!strcmp(op, "parse")) result = sifra_nerd_parse(a, b);
        else if (!strcmp(op, "totp")) result = sifra_totp(a, (uint64_t)time(NULL), false);
        else if (!strcmp(op, "validateTotp")) result = sifra_totp(a, 0, true);
        else result = sifra_android_action(op, a, b, c, d);
    }
    if (result) {
        output = bytes(env, result);
        wipe(result, strlen(result));
        sifra_string_free(result);
    }
    (*env)->ReleaseStringUTFChars(env, operation, op);
    clear_text(a);
    clear_text(b);
    clear_text(c);
    clear_text(d);
    return output ? output : bytes(env, "{\"ok\":false,\"error\":\"Invalid vault request.\"}");
}

JNIEXPORT jbyteArray JNICALL Java_com_sifra_vault_Core_emptyTrashResult(
    JNIEnv *env, jclass type, jlong handle, jint readable, jint unreadable) {
    if (readable < 0 || unreadable < 0) {
        return bytes(env, "{\"ok\":false,\"error\":\"Invalid Trash counts.\"}");
    }
    char *result = sifra_trash_empty((SifraSession *)(intptr_t)handle, (size_t)readable, (size_t)unreadable);
    if (!result) return NULL;
    jbyteArray output = bytes(env, result);
    sifra_string_free(result);
    return output;
}

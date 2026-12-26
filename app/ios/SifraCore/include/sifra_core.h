#ifndef SIFRA_CORE_H
#define SIFRA_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Opaque unlocked vault session.
typedef struct SifraSession SifraSession;
char *sifra_about_algorithms(void);
void sifra_configure_key_file(const char *path);
SifraSession *sifra_vault_recover(const char *path, const char *password, const char *words);
typedef struct SifraPairing SifraPairing;
char *sifra_create_backup(const uint8_t *json, size_t json_len, const uint8_t *key, size_t key_len, const char *password);
char *sifra_restore_backup(const uint8_t *bytes, size_t len, const char *password, const char *directory);
uint8_t sifra_password_strength(const uint8_t *bytes, size_t len);
char *sifra_default_password_symbols(void);
/// Returns the generated value and strengthLevel in the JSON envelope. Pass NULL for symbols to omit punctuation.
char *sifra_generate_password(size_t length, bool uppercase, bool lowercase, bool digits, const char *symbols, bool pronounceable);
char *sifra_generate_recovery_words(void);
bool sifra_valid_recovery_qr(const char *code);
bool sifra_check_recovery(const uint8_t *bytes, size_t len, const char *words);
char *sifra_verify_recovery(const uint8_t *bytes, size_t len, const char *words);
bool sifra_pairing_supports_xwing(void);
SifraPairing *sifra_pairing_start(const char *path, uint64_t now_ms, bool xwing);
struct SifraPairing *sifra_pairing_start_bytes(const uint8_t *bytes, size_t len, uint64_t now_ms, bool xwing);
char *sifra_vault_header_status(const uint8_t *bytes, size_t len);
char *sifra_vault_remote_key_changed(const struct SifraSession *session, const uint8_t *bytes, size_t len);
char *sifra_vault_adopt_rotated(struct SifraSession *session, const uint8_t *base, size_t base_len,
    const uint8_t *remote, size_t remote_len, const uint8_t *archive, size_t key_len, bool read_only,
    const char *words, struct SifraPairing *pair, const char *reply, uint64_t now_ms);
char *sifra_pairing_request(const SifraPairing *pair);
char *sifra_pairing_reply(const SifraSession *session, const char *request);
SifraSession *sifra_pairing_accept(SifraPairing *pair, const char *path, const char *reply, const char *password, uint64_t now_ms);
void sifra_pairing_free(SifraPairing *pair);
char *sifra_device_unlock_key(const char *password);
SifraSession *sifra_unlock_with_device_key(const char *path, const uint8_t *key, size_t len, const char *words);
SifraSession *sifra_pairing_accept_with_device_key(SifraPairing *pair, const char *path, const char *reply, const uint8_t *key, size_t len, uint64_t now_ms);
char *sifra_archive_state(void);
char *sifra_set_aside_archive(bool only_invalid);
char *sifra_create_with_device_key(const char *path, const uint8_t *key, size_t len, const char *words);
char *sifra_create_registered(const uint8_t *key, size_t len, const char *path, const char *import_path, const char *words);
char *sifra_create_from_entries(const char *path, const char *words, const uint8_t *json, size_t json_len, const uint8_t *key, size_t key_len, const char *password);
char *sifra_change_archive_password(const char *current, const char *replacement);
bool sifra_verify_device_key(const uint8_t *key, size_t len);
char *sifra_rewrap_archive(const char *id, const uint8_t *key, size_t len, const uint8_t *current, size_t current_len, const char *password);
char *sifra_forget_device_registration(const uint8_t *key, size_t len, const char *id);
char *sifra_export_json(SifraSession *session);

/// Frees a string returned by this library.
void sifra_string_free(char *text);

/// The vault file header is present and the file can be read.
bool sifra_vault_exists(const char *path);

/// Creates an encrypted vault. `with_samples` adds the starter entries.
/// Returns {"ok":true} or {"ok":false,"error":"…"}.
char *sifra_vault_create(const char *path, const char *password, bool preview, const char *words);

/// Creates an encrypted vault from a supported JSON export and returns an import summary.
char *sifra_vault_import_entries(const char *path, const char *password, const char *source, const char *words);


/// Opens a vault. Returns null on failure; use sifra_last_error().
SifraSession *sifra_vault_unlock(const char *path, const char *password);

/// Last error message for calls that return null. Do not free.
const char *sifra_last_error(void);

/// Wipes the derived key and frees the session.
void sifra_session_free(SifraSession *session);

/// The whole vault as JSON: {"schema":1,"entries":[…]}. Free with sifra_string_free.
char *sifra_vault_json(SifraSession *session);
char *sifra_vault_refresh(SifraSession *session);
/// Updates the encryption of the local device key archive.
char *sifra_vault_merge_remote(SifraSession *session, const uint8_t *base, size_t base_len, const uint8_t *remote, size_t remote_len);
char *sifra_vault_retarget(SifraSession *session, const char *path);

/// A blank entry as JSON, with a fresh id.
char *sifra_android_change_vault_protection(SifraSession *session, const char *archive_key, const char *input);
char *sifra_vault_protection(const SifraSession *session);
char *sifra_vault_change_protection(SifraSession *session, const char *words, bool reuse, const uint8_t *archive_key, size_t key_len);
char *sifra_session_identity(const SifraSession *session);
char *sifra_vault_choose_copy(SifraSession *session, const uint8_t *bytes, size_t length, bool use_remote);
char *sifra_website_origin(const char *website);
char *sifra_website_icon(const char *website);
char *sifra_totp(const char *value, uint64_t now, bool validate_only);
char *sifra_entry_blank(void);

/// Inserts or replaces one entry from JSON and saves the encrypted file.
/// Returns {"ok":true} or {"ok":false,"error":"…"}; free with sifra_string_free.
char *sifra_entry_duplicate(const char *entry_json, bool include_values);
char *sifra_entry_save(SifraSession *session, const char *entry_json);

/// Deletes an entry and saves. Returns {"ok":true} or {"ok":false,"error":"…"}.
char *sifra_entry_delete(SifraSession *session, const char *id);
char *sifra_entries_delete(SifraSession *session, const char *ids_json);
char *sifra_trash_entries(SifraSession *session);
char *sifra_trash_empty(SifraSession *session, size_t readable, size_t unreadable);
char *sifra_trash_update(SifraSession *session, const char *id, bool restore);
bool sifra_trash_clear(const char *vault_id);
char *sifra_entry_move(SifraSession *source, SifraSession *destination, const char *id);
char *sifra_entries_move(SifraSession *source, SifraSession *destination, const char *ids_json);

/// Formats one entry (JSON) as the plain-text Nerd mode document.
char *sifra_nerd_format(const char *entry_json);

/// Parses Nerd mode text against the previous entry JSON. Returns the entry as
/// JSON, or {"error":"line …"} when a line cannot be read.
char *sifra_nerd_parse(const char *text, const char *previous_entry_json);

/// True when the text begins with the Sifra vault marker.
bool sifra_bytes_look_like_vault(const uint8_t *bytes, uintptr_t len);
char *sifra_vault_identity(const uint8_t *bytes, size_t len);
size_t sifra_vault_identity_prefix_size(void);


char *sifra_password_audit(const char *path, const uint8_t *key, size_t key_len, const char *sources);
void sifra_password_audit_pause(const uint8_t *key, size_t key_len);

/// A short version string, for the About screen.
const char *sifra_core_version(void);

#ifdef __cplusplus
}
#endif

#endif

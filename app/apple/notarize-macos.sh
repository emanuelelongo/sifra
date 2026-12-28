#!/usr/bin/env bash
set -euo pipefail

input_dir=${1:?Expected the directory containing the unsigned macOS packages}
output_dir=${2:?Expected the output directory for notarized packages}
: "${MACOS_CERTIFICATE_P12:?Configure the MACOS_CERTIFICATE_P12 GitHub secret}"
: "${MACOS_CERTIFICATE_PASSWORD:?Configure the MACOS_CERTIFICATE_PASSWORD GitHub secret}"
: "${MACOS_PROVISION_PROFILE:?Configure the MACOS_PROVISION_PROFILE GitHub secret}"
: "${APPLE_ACCOUNT:?Configure the APPLE_ACCOUNT GitHub secret}"
: "${APPLE_TEAM_ID:?Configure the APPLE_TEAM_ID GitHub secret}"
: "${APPLE_NOTARY_PASSWORD:?Configure the APPLE_NOTARY_PASSWORD GitHub secret}"

umask 077
work_dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/sifra-notarize.XXXXXX")
keychain="$work_dir/signing.keychain-db"
previous_keychains=()
while read -r path; do
    path=${path#\"}
    previous_keychains+=("${path%\"}")
done < <(security list-keychains -d user)
cleanup() {
    security list-keychains -d user -s "${previous_keychains[@]}"
    security delete-keychain "$keychain" 2>/dev/null || true
    rm -r -- "$work_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

keychain_password=$(openssl rand -hex 32)
printf '%s' "$MACOS_CERTIFICATE_P12" | base64 -D > "$work_dir/signing.p12"
security create-keychain -p "$keychain_password" "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security list-keychains -d user -s "$keychain" "${previous_keychains[@]}"
security import "$work_dir/signing.p12" -f pkcs12 -P "$MACOS_CERTIFICATE_PASSWORD" \
    -T /usr/bin/codesign -k "$keychain"
if ! security find-certificate -c 'Developer ID Certification Authority' "$keychain" >/dev/null 2>&1; then
    curl --fail --silent --show-error https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer \
        -o "$work_dir/developer-id-g2.cer"
    security import "$work_dir/developer-id-g2.cer" -t cert -k "$keychain"
fi
security set-key-partition-list -S apple-tool:,apple: -s -k "$keychain_password" "$keychain" >/dev/null
identity=$(security find-identity -v -p codesigning "$keychain" |
    awk -v team="($APPLE_TEAM_ID)" '/Developer ID Application:/ && index($0, team) {print $2}')
if [[ ! "$identity" =~ ^[0-9A-F]{40}$ ]]; then
    echo "Expected one valid Developer ID Application identity for the configured team." >&2
    exit 1
fi

profile="$work_dir/Sifra.provisionprofile"
entitlements="$work_dir/entitlements.plist"
printf '%s' "$MACOS_PROVISION_PROFILE" | base64 -D > "$profile"
security cms -D -i "$profile" -o "$work_dir/profile.plist"
python3 - "$work_dir/profile.plist" "$entitlements" "$APPLE_TEAM_ID" "$identity" <<'PY'
import datetime
import hashlib
import plistlib
import sys

profile_path, entitlements_path, team, identity = sys.argv[1:]
with open(profile_path, "rb") as file:
    profile = plistlib.load(file)
entitlements = {
    "com.apple.application-identifier": f"{team}.com.sifra.desktop",
    "com.apple.developer.team-identifier": team,
}
certificates = {hashlib.sha1(cert).hexdigest().upper() for cert in profile["DeveloperCertificates"]}
if (not profile.get("ProvisionsAllDevices") or profile["ExpirationDate"] <= datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        or identity not in certificates or any(profile["Entitlements"].get(key) != value for key, value in entitlements.items())):
    sys.exit("Expected a valid Developer ID profile for com.sifra.desktop and the configured signing certificate.")
with open(entitlements_path, "wb") as file:
    plistlib.dump(entitlements, file)
PY

for arch in arm64 x64; do
    folder="Sifra-macos-$arch"
    ditto -x -k "$input_dir/$folder.zip" "$work_dir/apps/$arch"
    app="$work_dir/apps/$arch/$folder/Sifra.app"
    cp "$profile" "$app/Contents/embedded.provisionprofile"
    codesign --force --options runtime --timestamp --sign "$identity" \
        --entitlements "$entitlements" "$app"
    codesign --verify --deep --strict "$app"
done

# Preserve the architecture directories to submit both Sifra.app bundles together.
ditto -c -k --sequesterRsrc "$work_dir/apps" "$work_dir/submission.zip"
notary_auth=(--apple-id "$APPLE_ACCOUNT" --team-id "$APPLE_TEAM_ID" --password "$APPLE_NOTARY_PASSWORD")
xcrun notarytool submit "$work_dir/submission.zip" "${notary_auth[@]}" \
    --wait --timeout 25m --output-format json > "$work_dir/status.json"
submission_id=$(plutil -extract id raw -o - "$work_dir/status.json")
xcrun notarytool log "$submission_id" "${notary_auth[@]}"
[[ $(plutil -extract status raw -o - "$work_dir/status.json") = Accepted ]]

mkdir -p "$output_dir"
for arch in arm64 x64; do
    folder="Sifra-macos-$arch"
    package="$work_dir/apps/$arch/$folder"
    xcrun stapler staple "$package/Sifra.app"
    xcrun stapler validate "$package/Sifra.app"
    codesign --verify --deep --strict "$package/Sifra.app"
    ditto -c -k --sequesterRsrc --keepParent "$package" "$output_dir/$folder.zip"
    unzip -tq "$output_dir/$folder.zip"
    unzip -p "$output_dir/$folder.zip" "$folder/LICENSE" | cmp LICENSE -
done

import CryptoKit
import Foundation
import IOKit
import Security

/// Stores per-SSID Wi-Fi passphrases in a user-private (`0600`) AES-256-GCM encrypted vault
/// keyed to this Mac's hardware platform UUID (`IOPlatformUUID`) + user UID.
///
/// Using an encrypted local vault instead of legacy Login Keychain items avoids macOS Keychain
/// ACL password prompts on every ad-hoc signed app update while keeping passphrases encrypted
/// at rest and bound to the local machine + user account.
public enum WifiCredentialStore {
    public static let defaultService = "com.netlock.app.wifi"

    private static let lock = NSLock()

    @discardableResult
    public static func savePassword(
        _ password: String,
        forSsid ssid: String,
        service: String = defaultService
    ) -> OSStatus {
        guard !ssid.isEmpty else { return errSecParam }
        lock.lock()
        defer { lock.unlock() }

        var dict = loadVaultLocked(service: service)
        dict[ssid] = password
        return saveVaultLocked(dict, service: service) ? errSecSuccess : errSecIO
    }

    public static func loadPassword(
        forSsid ssid: String,
        service: String = defaultService
    ) -> String? {
        guard !ssid.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }

        let dict = loadVaultLocked(service: service)
        guard let pwd = dict[ssid], !pwd.isEmpty else { return nil }
        return pwd
    }

    public static func hasPassword(
        forSsid ssid: String,
        service: String = defaultService
    ) -> Bool {
        guard !ssid.isEmpty else { return false }
        lock.lock()
        defer { lock.unlock() }

        let dict = loadVaultLocked(service: service)
        return !(dict[ssid]?.isEmpty ?? true)
    }

    @discardableResult
    public static func deletePassword(
        forSsid ssid: String,
        service: String = defaultService
    ) -> OSStatus {
        guard !ssid.isEmpty else { return errSecParam }
        lock.lock()
        defer { lock.unlock() }

        var dict = loadVaultLocked(service: service)
        guard dict.removeValue(forKey: ssid) != nil else {
            return errSecItemNotFound
        }
        if dict.isEmpty && service != defaultService {
            try? FileManager.default.removeItem(at: vaultURL(service: service))
            return errSecSuccess
        }
        return saveVaultLocked(dict, service: service) ? errSecSuccess : errSecIO
    }

    // MARK: - Private Encrypted Vault Helpers

    private static func vaultURL(service: String) -> URL {
        let fm = FileManager.default
        if service == defaultService {
            let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            let dir = appSupport.appendingPathComponent("NetLock", isDirectory: true)
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            return dir.appendingPathComponent("wifi_vault.enc")
        }
        let safe = service.replacingOccurrences(of: "/", with: "_")
        return fm.temporaryDirectory.appendingPathComponent("netlock_vault_\(safe).enc")
    }

    private static func deriveVaultKey(service: String) -> SymmetricKey {
        let hwUuid = platformUUID() ?? "fallback-mac-host"
        let uid = getuid()
        let ikmData = Data("NetLock.AES256GCM.Vault.v1|\(hwUuid)|uid=\(uid)|svc=\(service)".utf8)
        let hash = SHA256.hash(data: ikmData)
        return SymmetricKey(data: Data(hash))
    }

    private static func platformUUID() -> String? {
        let entry = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard entry != 0 else { return nil }
        defer { IOObjectRelease(entry) }
        guard let cfVal = IORegistryEntryCreateCFProperty(
            entry,
            kIOPlatformUUIDKey as CFString,
            kCFAllocatorDefault,
            0
        )?.takeRetainedValue() else {
            return nil
        }
        return cfVal as? String
    }

    private static func loadVaultLocked(service: String) -> [String: String] {
        let url = vaultURL(service: service)
        guard let combined = try? Data(contentsOf: url), !combined.isEmpty else {
            return [:]
        }
        let key = deriveVaultKey(service: service)
        guard let sealed = try? AES.GCM.SealedBox(combined: combined),
              let plain = try? AES.GCM.open(sealed, using: key),
              let dict = try? JSONDecoder().decode([String: String].self, from: plain) else {
            return [:]
        }
        return dict
    }

    private static func saveVaultLocked(_ dict: [String: String], service: String) -> Bool {
        let url = vaultURL(service: service)
        guard let plain = try? JSONEncoder().encode(dict) else { return false }
        let key = deriveVaultKey(service: service)
        guard let sealed = try? AES.GCM.seal(plain, using: key),
              let combined = sealed.combined else {
            return false
        }
        do {
            try combined.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            return true
        } catch {
            return false
        }
    }
}

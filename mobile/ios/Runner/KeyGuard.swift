// Pilotflame KeyGuard – hardware-backed protection of the app master key (MK).
//
//  * MK (32 random bytes, generated in Dart) is encrypted with ECIES
//    (eciesEncryptionCofactorVariableIVX963SHA256AESGCM) to a P-256 key that
//    lives in the Secure Enclave (non-exportable, this device only).
//  * Using that private key requires the app password (kSecAccessControl-
//    ApplicationPassword) – or, for the optional second key, current biometry.
//    Guessing therefore has to happen on this device, through the Secure
//    Enclave / securityd; the encrypted blob alone is useless elsewhere.
//  * Without a Secure Enclave (simulator) a regular Keychain key with the same
//    access control is used and reported as `hardware: false`.
//  * Also: app-switcher cover, screen-capture detection, expiring local-only clipboard.
import Flutter
import LocalAuthentication
import Security
import UIKit
import UniformTypeIdentifiers

final class KeyGuard: NSObject {
  static let shared = KeyGuard()
  private var channel: FlutterMethodChannel?
  private var pendingUrl: String?

  /// pilotflame:// invite links (from AirDrop, Messages, Notes, QR camera)
  func openUrl(_ url: URL) {
    guard url.scheme == "pilotflame" else { return }
    if let ch = channel { ch.invokeMethod("openUrl", arguments: url.absoluteString) }
    else { pendingUrl = url.absoluteString }
  }
  private let tagPw = "app.pilotflame.mk.pw".data(using: .utf8)!
  private let tagBio = "app.pilotflame.mk.bio".data(using: .utf8)!
  private let blobPw = "app.pilotflame.mk.pw.blob"
  private let blobBio = "app.pilotflame.mk.bio.blob"
  private let alg = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

  func register(messenger: FlutterBinaryMessenger) {
    let ch = FlutterMethodChannel(name: "pilotflame/keyguard", binaryMessenger: messenger)
    ch.setMethodCallHandler { [weak self] call, result in self?.handle(call, result) }
    channel = ch
    NotificationCenter.default.addObserver(
      self, selector: #selector(capturedChanged), name: UIScreen.capturedDidChangeNotification, object: nil)
  }

  @objc private func capturedChanged() {
    channel?.invokeMethod("captured", arguments: UIScreen.main.isCaptured)
  }

  private var hasSecureEnclave: Bool {
    #if targetEnvironment(simulator)
      return false
    #else
      return true
    #endif
  }

  private func handle(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
    let a = call.arguments as? [String: Any] ?? [:]
    switch call.method {
    case "capabilities":
      let ctx = LAContext()
      var err: NSError?
      let bio = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
      let kind = bio ? (ctx.biometryType == .faceID ? "faceID" : (ctx.biometryType == .touchID ? "touchID" : "other")) : "none"
      result(["hardware": hasSecureEnclave, "biometry": kind, "configured": blob(blobPw) != nil,
              "biometricEnabled": blob(blobBio) != nil, "captured": UIScreen.main.isCaptured])
    case "setup":
      guard let pw = a["password"] as? String, let mk = (a["mk"] as? FlutterStandardTypedData)?.data, mk.count == 32 else {
        return result(FlutterError(code: "arg", message: nil, details: nil))
      }
      do {
        reset()
        let key = try createKey(tag: tagPw, flags: [.privateKeyUsage, .applicationPassword], password: pw)
        try storeBlob(blobPw, try encrypt(mk, key))
        result(["hardware": hasSecureEnclave])
      } catch { result(FlutterError(code: "setup", message: "\(error)", details: nil)) }
    case "enableBiometric":
      guard let mk = (a["mk"] as? FlutterStandardTypedData)?.data, mk.count == 32 else {
        return result(FlutterError(code: "arg", message: nil, details: nil))
      }
      do {
        deleteKey(tagBio); deleteBlob(blobBio)
        let key = try createKey(tag: tagBio, flags: [.privateKeyUsage, .biometryCurrentSet], password: nil)
        try storeBlob(blobBio, try encrypt(mk, key))
        result(true)
      } catch { result(FlutterError(code: "bio", message: "\(error)", details: nil)) }
    case "disableBiometric":
      deleteKey(tagBio); deleteBlob(blobBio); result(true)
    case "unlockPassword":
      guard let pw = a["password"] as? String else { return result(FlutterError(code: "arg", message: nil, details: nil)) }
      let ctx = LAContext()
      ctx.setCredential(pw.data(using: .utf8), type: .applicationPassword)
      decryptAsync(tag: tagPw, blob: blobPw, ctx: ctx, result: result)
    case "unlockBiometric":
      let ctx = LAContext()
      ctx.localizedReason = (a["reason"] as? String) ?? "Pilotflame entsperren"
      decryptAsync(tag: tagBio, blob: blobBio, ctx: ctx, result: result)
    case "takePendingUrl":
      result(pendingUrl); pendingUrl = nil
    case "share":
      let text = (a["text"] as? String) ?? ""
      let vc = UIActivityViewController(activityItems: [text], applicationActivities: nil)
      vc.excludedActivityTypes = [.copyToPasteboard, .saveToCameraRoll, .addToReadingList, .print]
      let root = UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.keyWindow }.first?.rootViewController
      vc.popoverPresentationController?.sourceView = root?.view
      root?.present(vc, animated: true)
      result(true)
    case "reset":
      reset(); result(true)
    case "copyEphemeral":
      let text = (a["text"] as? String) ?? ""
      let secs = (a["seconds"] as? Double) ?? 60
      UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]],
                                    options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(secs)])
      result(true)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  // MARK: keys

  private func createKey(tag: Data, flags: SecAccessControlCreateFlags, password: String?) throws -> SecKey {
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, &err) else {
      throw err!.takeRetainedValue() as Error
    }
    var priv: [String: Any] = [kSecAttrIsPermanent as String: true, kSecAttrApplicationTag as String: tag,
                               kSecAttrAccessControl as String: ac]
    if let pw = password {
      let ctx = LAContext()
      ctx.setCredential(pw.data(using: .utf8), type: .applicationPassword)
      priv[kSecUseAuthenticationContext as String] = ctx
    }
    var attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                                kSecAttrKeySizeInBits as String: 256, kSecPrivateKeyAttrs as String: priv]
    if hasSecureEnclave { attrs[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave }
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
      throw err!.takeRetainedValue() as Error
    }
    return key
  }

  private func encrypt(_ mk: Data, _ priv: SecKey) throws -> Data {
    var err: Unmanaged<CFError>?
    guard let pub = SecKeyCopyPublicKey(priv),
          let ct = SecKeyCreateEncryptedData(pub, alg, mk as CFData, &err) as Data? else {
      throw err?.takeRetainedValue() as Error? ?? NSError(domain: "keyguard", code: 1)
    }
    return ct
  }

  private func decryptAsync(tag: Data, blob name: String, ctx: LAContext, result: @escaping FlutterResult) {
    DispatchQueue.global(qos: .userInitiated).async {
      guard let ct = self.blob(name) else {
        return DispatchQueue.main.async { result(FlutterError(code: "notset", message: nil, details: nil)) }
      }
      let q: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag,
                              kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                              kSecReturnRef as String: true, kSecUseAuthenticationContext as String: ctx]
      var item: CFTypeRef?
      var err: Unmanaged<CFError>?
      let st = SecItemCopyMatching(q as CFDictionary, &item)
      guard st == errSecSuccess, let key = item else {
        return DispatchQueue.main.async { result(FlutterError(code: "denied", message: "\(st)", details: nil)) }
      }
      let pt = SecKeyCreateDecryptedData(key as! SecKey, self.alg, ct as CFData, &err) as Data?
      DispatchQueue.main.async {
        if let pt = pt { result(FlutterStandardTypedData(bytes: pt)) }
        else { result(FlutterError(code: "denied", message: "\(err?.takeRetainedValue().localizedDescription ?? "")", details: nil)) }
      }
    }
  }

  private func deleteKey(_ tag: Data) {
    SecItemDelete([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag] as CFDictionary)
  }

  // MARK: blobs (ciphertext only) in the Keychain, never backed up / synced

  private func storeBlob(_ name: String, _ data: Data) throws {
    deleteBlob(name)
    let st = SecItemAdd([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "app.pilotflame",
                         kSecAttrAccount as String: name, kSecValueData as String: data,
                         kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                         kSecAttrSynchronizable as String: false] as CFDictionary, nil)
    if st != errSecSuccess { throw NSError(domain: "keyguard", code: Int(st)) }
  }

  private func blob(_ name: String) -> Data? {
    var item: CFTypeRef?
    let st = SecItemCopyMatching([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "app.pilotflame",
                                  kSecAttrAccount as String: name, kSecReturnData as String: true] as CFDictionary, &item)
    return st == errSecSuccess ? item as? Data : nil
  }

  private func deleteBlob(_ name: String) {
    SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "app.pilotflame",
                   kSecAttrAccount as String: name] as CFDictionary)
  }

  private func reset() {
    deleteKey(tagPw); deleteKey(tagBio); deleteBlob(blobPw); deleteBlob(blobBio)
  }

  // MARK: app switcher cover

  private var cover: UIView?
  func coverWindow(_ window: UIWindow?) {
    guard let w = window, cover == nil else { return }
    let v = UIView(frame: w.bounds)
    v.backgroundColor = .systemBackground
    v.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    let label = UILabel()
    label.text = "Pilotflame"
    label.font = .systemFont(ofSize: 22, weight: .semibold)
    label.translatesAutoresizingMaskIntoConstraints = false
    v.addSubview(label)
    NSLayoutConstraint.activate([label.centerXAnchor.constraint(equalTo: v.centerXAnchor),
                                 label.centerYAnchor.constraint(equalTo: v.centerYAnchor)])
    w.addSubview(v)
    cover = v
  }

  func uncover() {
    cover?.removeFromSuperview()
    cover = nil
  }
}

import DeviceCheck
import Flutter
import Security

/// App Attest (DCAppAttestService) and the keychain item that holds the attested key id.
public class SupabaseAppCheckPlugin: NSObject, FlutterPlugin {
  public static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(name: "supabase_app_check", binaryMessenger: registrar.messenger())
    registrar.addMethodCallDelegate(SupabaseAppCheckPlugin(), channel: channel)
  }

  private let keyIdItem: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "supabase_app_check",
    kSecAttrAccount as String: "app_attest_key_id",
  ]

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any]
    let keyId = args?["keyId"] as? String ?? ""
    let clientDataHash = (args?["clientDataHash"] as? FlutterStandardTypedData)?.data ?? Data()
    let service = DCAppAttestService.shared

    switch call.method {
    case "generateKey":
      service.generateKey { newKeyId, error in Self.reply(result, newKeyId, error) }
    case "attestKey":
      service.attestKey(keyId, clientDataHash: clientDataHash) { object, error in
        Self.reply(result, object.map { FlutterStandardTypedData(bytes: $0) }, error)
      }
    case "generateAssertion":
      service.generateAssertion(keyId, clientDataHash: clientDataHash) { assertion, error in
        Self.reply(result, assertion.map { FlutterStandardTypedData(bytes: $0) }, error)
      }
    case "readKeyId":
      var query = keyIdItem
      query[kSecReturnData as String] = true
      var item: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &item)
      if status == errSecItemNotFound {
        result(nil)
      } else if status == errSecSuccess, let data = item as? Data {
        result(String(data: data, encoding: .utf8))
      } else {
        result(Self.keychainError(status))
      }
    case "writeKeyId":
      SecItemDelete(keyIdItem as CFDictionary)
      var item = keyIdItem
      item[kSecValueData as String] = Data(keyId.utf8)
      // ThisDeviceOnly: a backup restored on another device must not bring a key id whose key stayed behind.
      item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      let status = SecItemAdd(item as CFDictionary, nil)
      result(status == errSecSuccess ? nil : Self.keychainError(status))
    case "deleteKeyId":
      let status = SecItemDelete(keyIdItem as CFDictionary)
      result(status == errSecSuccess || status == errSecItemNotFound ? nil : Self.keychainError(status))
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  // App Attest calls back on its own queue; Flutter results must be sent on the main thread.
  // The code is the DCError.Code raw value ("3" is invalidKey), so Dart can react to it.
  private static func reply(_ result: @escaping FlutterResult, _ value: Any?, _ error: Error?) {
    DispatchQueue.main.async {
      if let error = error as NSError? {
        result(FlutterError(code: String(error.code), message: error.localizedDescription, details: error.domain))
      } else {
        result(value)
      }
    }
  }

  private static func keychainError(_ status: OSStatus) -> FlutterError {
    FlutterError(code: "keychain", message: SecCopyErrorMessageString(status, nil) as String?, details: Int(status))
  }
}

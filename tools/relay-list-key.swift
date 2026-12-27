#!/usr/bin/env swift
// Signs the relay list, and the file about new desktop versions, with an Ed25519
// key kept in the login keychain of the owner's Mac. The private key is never
// printed or written to a file.
//
//   swift tools/relay-list-key.swift create   make the key, print the public key
//   swift tools/relay-list-key.swift public   print the public key
//   swift tools/relay-list-key.swift sign     write online_relays_gps.csv.sig
//   swift tools/relay-list-key.swift verify   check that file against the key
//
// `sign` and `verify` take another file as well: `sign desktop.json` writes
// desktop.json.sig.
//
// The signature covers the exact bytes of the file and is stored as one line of
// Base64. Run it from the root of this repository.

import CryptoKit
import Foundation
import Security

let signedFiles = ["online_relays_gps.csv", "desktop.json"]
let name = CommandLine.arguments.dropFirst(2).first ?? signedFiles[0]
let file = URL(fileURLWithPath: name)
let signatureFile = URL(fileURLWithPath: name + ".sig")
let item: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "Yarik relay list signing key",
    kSecAttrAccount as String: "ed25519-v1"
]

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

func loadKey() -> Curve25519.Signing.PrivateKey? {
    var query = item
    query[kSecReturnData as String] = true
    var result: CFTypeRef?
    switch SecItemCopyMatching(query as CFDictionary, &result) {
    case errSecSuccess:
        guard let data = result as? Data,
              let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: data) else {
            fail("The keychain item is not a valid key.")
        }
        return key
    case errSecItemNotFound:
        return nil
    case let status:
        fail("The keychain refused to give the key (\(status)).")
    }
}

func requireKey() -> Curve25519.Signing.PrivateKey {
    guard let key = loadKey() else { fail("No signing key in this keychain. Run `create` first.") }
    return key
}

func readFile() -> Data {
    // The apps trust whatever this key has signed, so it signs nothing else.
    guard signedFiles.contains(name) else {
        fail("This key signs only \(signedFiles.joined(separator: " and ")).")
    }
    guard let data = try? Data(contentsOf: file), !data.isEmpty else {
        fail("\(name) not found. Run this from the root of the repository.")
    }
    return data
}

switch CommandLine.arguments.dropFirst().first {
case "create":
    // The apps trust one key, so a second one must never replace it silently.
    guard loadKey() == nil else { fail("A signing key already exists. `public` prints its public part.") }
    let key = Curve25519.Signing.PrivateKey()
    var attributes = item
    attributes[kSecAttrLabel as String] = "Yarik relay list signing key"
    attributes[kSecValueData as String] = key.rawRepresentation
    let status = SecItemAdd(attributes as CFDictionary, nil)
    guard status == errSecSuccess else { fail("The keychain refused to store the key (\(status)).") }
    print(key.publicKey.rawRepresentation.base64EncodedString())

case "public":
    print(requireKey().publicKey.rawRepresentation.base64EncodedString())

case "sign":
    let key = requireKey()
    guard let signature = try? key.signature(for: readFile()) else { fail("Signing failed.") }
    do {
        try Data((signature.base64EncodedString() + "\n").utf8).write(to: signatureFile, options: .atomic)
    } catch {
        fail("Could not write the signature file.")
    }
    print("Wrote \(signatureFile.lastPathComponent). Commit it together with \(name).")

case "verify":
    guard let text = try? String(contentsOf: signatureFile, encoding: .utf8),
          let signature = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines)),
          requireKey().publicKey.isValidSignature(signature, for: readFile()) else {
        fail("The signature does not match \(name).")
    }
    print("The signature matches \(name).")

default:
    fail("Usage: swift tools/relay-list-key.swift create|public|sign|verify [file]")
}

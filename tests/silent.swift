import CryptoKit
import Foundation

struct Envelope: Codable {
    let handle: Data
    let peer: Data
    let box: Data
}

let level = CommandLine.arguments[1]
let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], nil)!
let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
let peer = P256.KeyAgreement.PrivateKey()
let secret = try peer.sharedSecretFromKeyAgreement(with: key.publicKey)
let shared = secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("approval-broker-v1".utf8), sharedInfo: Data(level.utf8), outputByteCount: 32)
let box = try AES.GCM.seal(Data("planted".utf8), using: shared).combined!
FileHandle.standardOutput.write(try JSONEncoder().encode(Envelope(handle: key.dataRepresentation, peer: peer.publicKey.x963Representation, box: box)))

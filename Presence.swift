import CoreServices
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication

struct Envelope: Codable {
    let handle: Data
    let peer: Data
    let box: Data
}

enum Failure: Error { case invalid, opensWithoutPerson }

func derive(_ secret: SharedSecret, _ level: String) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("approval-broker-v1".utf8), sharedInfo: Data(level.utf8), outputByteCount: 32)
}

func seal(_ data: Data, _ level: String) throws -> Data {
    guard !data.isEmpty, let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) else { throw Failure.invalid }
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let peer = P256.KeyAgreement.PrivateKey()
    let secret = try peer.sharedSecretFromKeyAgreement(with: key.publicKey)
    guard let box = try AES.GCM.seal(data, using: derive(secret, level)).combined else { throw Failure.invalid }
    let sealed = try JSONEncoder().encode(Envelope(handle: key.dataRepresentation, peer: peer.publicKey.x963Representation, box: box))
    try requirePerson(sealed, level)
    return sealed
}

func unseal(_ data: Data, _ level: String, _ context: LAContext) throws -> Data {
    let envelope = try JSONDecoder().decode(Envelope.self, from: data)
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: envelope.handle, authenticationContext: context)
    let peer = try P256.KeyAgreement.PublicKey(x963Representation: envelope.peer)
    let secret = try key.sharedSecretFromKeyAgreement(with: peer)
    return try AES.GCM.open(AES.GCM.SealedBox(combined: envelope.box), using: derive(secret, level))
}

func requirePerson(_ data: Data, _ level: String) throws {
    let context = LAContext()
    defer { context.invalidate() }
    context.interactionNotAllowed = true
    do {
        _ = try unseal(data, level, context)
    } catch let error as NSError where error.domain == LAError.errorDomain && error.code == LAError.notInteractive.rawValue {
        return
    }
    throw Failure.opensWithoutPerson
}

func ask(_ data: Data, _ level: String, _ prompt: String) throws -> Data {
    try requirePerson(data, level)
    let context = LAContext()
    defer { context.invalidate() }
    context.localizedReason = prompt
    context.touchIDAuthenticationAllowableReuseDuration = 0
    return try unseal(data, level, context)
}

func browse(_ data: Data) throws {
    guard let link = URL(string: String(decoding: data, as: UTF8.self)), link.scheme == "https", link.host != nil,
        LSOpenCFURLRef(link as CFURL, nil) == noErr
    else { throw Failure.invalid }
}

let args = CommandLine.arguments
alarm(85)
do {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    switch args.dropFirst().first {
    case "seal" where args.count == 3:
        FileHandle.standardOutput.write(try seal(input, args[2]))
    case "open" where args.count == 4:
        FileHandle.standardOutput.write(try ask(input, args[2], args[3]))
    case "browse" where args.count == 2:
        try browse(input)
    default: throw Failure.invalid
    }
} catch Failure.opensWithoutPerson {
    FileHandle.standardError.write(Data("Refused before asking: this opens without a person.\n".utf8))
    exit(3)
} catch {
    FileHandle.standardError.write(Data("Not approved or unavailable.\n".utf8))
    exit(1)
}

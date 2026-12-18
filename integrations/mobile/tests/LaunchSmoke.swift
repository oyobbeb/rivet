import CryptoKit
import Foundation

@main
enum LaunchSmoke {
    static func emit(_ bytes: Data) {
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        FileHandle.standardOutput.write(Data((hex + "\n").utf8))
    }

    static func main() throws {
        let key = P256.Signing.PrivateKey()
        emit(key.publicKey.x963Representation)
        guard let hex = CommandLine.arguments.dropFirst().first ?? readLine(),
              hex.utf8.count == 64, hex.allSatisfy(\.isHexDigit) else { exit(2) }
        let digits = Array(hex)
        let nonce = Data(stride(from: 0, to: 64, by: 2).map {
            UInt8(String(digits[$0...($0 + 1)]), radix: 16)!
        })
        emit(try RivetLaunch.sign(audience: "demo.example", tenant: "acme",
                                  device: "device-1", nonce: nonce) {
            try key.signature(for: $0)
        })
    }
}

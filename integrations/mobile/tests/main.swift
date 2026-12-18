import Foundation

func read(_ name: String) throws -> [UInt8] {
    Array(try Data(contentsOf: URL(fileURLWithPath: name)))
}

var data = try read("artifact.bin")
let key = try read("public.bin")
let sig = try read("signature.bin")
precondition(Rivet.verify(data, publicKey: key, signature: sig))
precondition(!Rivet.verify([], publicKey: key, signature: sig))
precondition(!Rivet.verify(data, publicKey: Array(key.dropLast()), signature: sig))
precondition(!Rivet.verify(data, publicKey: key, signature: sig + [0]))
data[0] ^= 1
precondition(!Rivet.verify(data, publicKey: key, signature: sig))
print("Swift verification passed")

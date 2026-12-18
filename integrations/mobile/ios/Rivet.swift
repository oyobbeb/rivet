public enum Rivet {
    public static func verify(_ data: [UInt8], publicKey: [UInt8], signature: [UInt8]) -> Bool {
        rivet_verify_bytes_v1(data, data.count, publicKey, publicKey.count,
                              signature, signature.count) == 1
    }
}

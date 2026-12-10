//
//  RawSignatureDerTests.swift
//  eudiWalletOidcIosTests
//

import XCTest
import CryptoKit
import Security
@testable import eudiWalletOidcIos

/// A JWS ES256 signature is r || s, 32 bytes each. The DER form handed to SecKeyVerifySignature
/// must hold minimal integers: with a leading zero byte kept, about one signature in 250 failed.
final class RawSignatureDerTests: XCTestCase {

    func testLeadingZeroIsDropped() {
        let r = Data([0x00, 0x7F] + [UInt8](repeating: 0x11, count: 30))
        let s = Data([0x80] + [UInt8](repeating: 0x22, count: 31))
        let der = X509SanRequestVerifier.shared.convertRawSignatureToASN1DER(r + s)!
        let expected = Data([0x30, 31 + 2 + 33 + 2, 0x02, 31, 0x7F] + [UInt8](repeating: 0x11, count: 30)
                            + [0x02, 33, 0x00, 0x80] + [UInt8](repeating: 0x22, count: 31))
        XCTAssertEqual(der, expected)
    }

    func testSignaturesWithLeadingZeroVerify() throws {
        let key = P256.Signing.PrivateKey()
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                                         kSecAttrKeyClass as String: kSecAttrKeyClassPublic]
        let publicKey = try XCTUnwrap(SecKeyCreateWithData(key.publicKey.x963Representation as CFData, attributes as CFDictionary, nil))
        var withLeadingZero = 0
        for i in 0..<20000 where withLeadingZero < 10 {
            let message = Data("message \(i)".utf8)
            let raw = try key.signature(for: message).rawRepresentation
            guard (raw[0] == 0 && raw[1] < 0x80) || (raw[32] == 0 && raw[33] < 0x80) else { continue }
            withLeadingZero += 1
            let der = try XCTUnwrap(X509SanRequestVerifier.shared.convertRawSignatureToASN1DER(raw))
            XCTAssertTrue(SecKeyVerifySignature(publicKey, .ecdsaSignatureMessageX962SHA256, message as CFData, der as CFData, nil))
        }
        XCTAssertEqual(withLeadingZero, 10)
    }
}

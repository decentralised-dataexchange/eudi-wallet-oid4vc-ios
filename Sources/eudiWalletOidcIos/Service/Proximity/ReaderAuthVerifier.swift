//
//  ReaderAuthVerifier.swift
//  eudiWalletOidcIos
//

import ASN1Decoder
import Foundation
import Security
import SwiftCBOR

/// A `readerAuth` that was present but could not be verified. The request is refused.
public struct ReaderAuthException: Error, LocalizedError, Equatable {
    public let message: String
    public var errorDescription: String? { message }
}

/// ISO/IEC 18013-5 section 9.1.4 reader authentication: `readerAuth` is a COSE_Sign1 with a detached
/// payload over `ReaderAuthenticationBytes`, which binds the request to this session:
///
///     ReaderAuthentication = ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes]
///     ReaderAuthenticationBytes = #6.24(bstr .cbor ReaderAuthentication)
///
/// The reader's certificate chain is the `x5chain` header (label 33), leaf first. The chain is checked
/// as an OpenID4VP `x509_*` request's is. Whether the reader is trusted is the host's decision, from
/// `ReaderAuth.certificateChain`.
public enum ReaderAuthVerifier {

    private static let headerAlg: CBOR = .unsignedInt(1)
    private static let headerX5chain: CBOR = .unsignedInt(33)

    /// - Parameters:
    ///   - readerAuth: the `readerAuth` COSE_Sign1 of a DocRequest.
    ///   - sessionTranscript: the session's SessionTranscript as encoded: the bytes inside the tag 24 of
    ///     `SessionTranscriptBytes`. Spliced in as is, since the reader signed exactly these bytes.
    ///   - itemsRequestBytes: the DocRequest's ItemsRequest, as the bytes inside its tag 24.
    /// - Throws: `ReaderAuthException` when the signature or the certificate chain does not verify.
    public static func verify(readerAuth: CBOR, sessionTranscript: [UInt8], itemsRequestBytes: [UInt8]) throws -> ReaderAuth {
        var sign1 = readerAuth
        if case let .tagged(_, inner) = readerAuth { sign1 = inner }
        guard case let .array(parts) = sign1, parts.count == 4 else { throw failure("readerAuth is not a COSE_Sign1") }
        guard case let .byteString(protectedBytes) = parts[0] else { throw failure("readerAuth has no protected header") }
        var protectedHeader: CBOR?
        if !protectedBytes.isEmpty {
            guard let decoded = try? CBOR.decode(protectedBytes), case .map = decoded else {
                throw failure("readerAuth protected header is not a map")
            }
            protectedHeader = decoded
        }
        guard case let .byteString(signature) = parts[3] else { throw failure("readerAuth has no signature") }

        let chain = try certificateChain(value(parts[1], headerX5chain) ?? value(protectedHeader, headerX5chain))
        let algorithm: SecKeyAlgorithm
        switch value(protectedHeader, headerAlg) {
        case .negativeInt(6)?: algorithm = .ecdsaSignatureMessageX962SHA256   // ES256 (-7)
        case .negativeInt(34)?: algorithm = .ecdsaSignatureMessageX962SHA384  // ES384 (-35)
        case .negativeInt(35)?: algorithm = .ecdsaSignatureMessageX962SHA512  // ES512 (-36)
        default: throw failure("readerAuth algorithm is not supported")
        }

        // ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes]: a 3-item array (0x83).
        let readerAuthentication: [UInt8] = [0x83]
            + CBOR.utf8String("ReaderAuthentication").encode()
            + sessionTranscript
            + CBOR.tagged(CBOR.Tag(rawValue: 24), .byteString(itemsRequestBytes)).encode()
        let readerAuthenticationBytes = CBOR.tagged(CBOR.Tag(rawValue: 24), .byteString(readerAuthentication)).encode()
        let sigStructure = CBOR.array([
            .utf8String("Signature1"),
            .byteString(protectedBytes),
            .byteString([]),
            .byteString(readerAuthenticationBytes),
        ]).encode()

        guard let leaf = SecCertificateCreateWithData(nil, Data(chain[0]) as CFData),
              let key = SecCertificateCopyKey(leaf),
              let der = rawToDer(signature),
              SecKeyVerifySignature(key, algorithm, Data(sigStructure) as CFData, der as CFData, nil) else {
            throw failure("the reader's signature is not valid")
        }

        let base64Chain = chain.map { Data($0).base64EncodedString() }
        guard X509SanRequestVerifier.shared.validateTrustChain(x5cChain: base64Chain) else {
            throw failure("the reader's certificate chain is not valid")
        }

        return ReaderAuth(certificateChain: base64Chain, organisationName: organisationName(chain[0]))
    }

    private static func value(_ header: CBOR?, _ label: CBOR) -> CBOR? {
        guard case let .map(map)? = header else { return nil }
        return map[label]
    }

    private static func certificateChain(_ x5chain: CBOR?) throws -> [[UInt8]] {
        let encoded: [[UInt8]]
        switch x5chain {
        case let .byteString(certificate)?:
            encoded = [certificate]
        case let .array(items)?:
            encoded = try items.map {
                guard case let .byteString(certificate) = $0 else {
                    throw failure("readerAuth x5chain is not a list of certificates")
                }
                return certificate
            }
        default:
            throw failure("readerAuth has no x5chain")
        }
        guard !encoded.isEmpty else { throw failure("readerAuth has no x5chain") }
        return encoded
    }

    /// The subject's O, or its CN when it has none.
    private static func organisationName(_ certificate: [UInt8]) -> String? {
        guard let parsed = try? X509Certificate(data: Data(certificate)) else { return nil }
        return parsed.subject(oid: .organizationName)?.first ?? parsed.subject(oid: .commonName)?.first
    }

    /// COSE carries ECDSA signatures as r || s; Security verifies DER.
    private static func rawToDer(_ raw: [UInt8]) -> Data? {
        guard !raw.isEmpty, raw.count % 2 == 0 else { return nil }
        func integer(_ bytes: ArraySlice<UInt8>) -> [UInt8] {
            var value = Array(bytes.drop(while: { $0 == 0 }))
            if value.isEmpty { value = [0] }
            if value[0] & 0x80 != 0 { value.insert(0, at: 0) }
            return [0x02, UInt8(value.count)] + value
        }
        let half = raw.count / 2
        let body = integer(raw[0..<half]) + integer(raw[half...])
        let length: [UInt8] = body.count < 128 ? [UInt8(body.count)] : [0x81, UInt8(body.count)]
        return Data([0x30] + length + body)
    }

    private static func failure(_ message: String) -> ReaderAuthException { ReaderAuthException(message: message) }
}

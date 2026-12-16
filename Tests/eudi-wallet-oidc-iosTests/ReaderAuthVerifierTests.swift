import CryptoKit
import XCTest
import SwiftCBOR
@testable import eudiWalletOidcIos

/// ISO/IEC 18013-5 reader authentication. The certificates are self-signed test certificates for a
/// throwaway P-256 key; the expired one has the same key.
final class ReaderAuthVerifierTests: XCTestCase {

    private let readerKey = try! P256.Signing.PrivateKey(derRepresentation: Data(base64Encoded: "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQga8r79w/YNVVInZamQb7XevfgFP6RMAu49JQ5LX9XnnShRANCAASg5Oj0+75pUFTXu6ygp/cobQ/c8l+NyRoPKqYk9Zo1GdMTeNn7Qa8sLEJlJ+ltYMq57ixi7frpi1agNrLbxO/G")!)
    private let readerCert = [UInt8](Data(base64Encoded: "MIIBzjCCAXWgAwIBAgIUGIIT3YEBImXTHt+mWF85B3mFiP8wCgYIKoZIzj0EAwIwPTELMAkGA1UEBhMCU0UxGDAWBgNVBAoMD1Rlc3QgUmVhZGVyIE9yZzEUMBIGA1UEAwwLVGVzdCBSZWFkZXIwHhcNMjYxMjExMTAzNTU2WhcNMzYxMjA4MTAzNTU2WjA9MQswCQYDVQQGEwJTRTEYMBYGA1UECgwPVGVzdCBSZWFkZXIgT3JnMRQwEgYDVQQDDAtUZXN0IFJlYWRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKDk6PT7vmlQVNe7rKCn9yhtD9zyX43JGg8qpiT1mjUZ0xN42ftBrywsQmUn6W1gyrnuLGLt+umLVqA2stvE78ajUzBRMB0GA1UdDgQWBBSjyOWwKk0r/R6NSEZ3rudqf6FubTAfBgNVHSMEGDAWgBSjyOWwKk0r/R6NSEZ3rudqf6FubTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIGrQnlsAi0bKPKl3OLyes3+58f4a0Jtog/TzxvWtvry2AiBitsoKI8zLaBFIL8GLTCtAxGFLRMgS9srOs0qt9lCB8Q==")!)
    private let expiredCert = [UInt8](Data(base64Encoded: "MIIBhzCCAS2gAwIBAgIUBYIimKuKlFi6H3ZVD3apBhcuVnUwCgYIKoZIzj0EAwIwGTEXMBUGA1UECgwORXhwaXJlZCBSZWFkZXIwHhcNMjAwMTAxMDAwMDAwWhcNMjEwMTAxMDAwMDAwWjAZMRcwFQYDVQQKDA5FeHBpcmVkIFJlYWRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKDk6PT7vmlQVNe7rKCn9yhtD9zyX43JGg8qpiT1mjUZ0xN42ftBrywsQmUn6W1gyrnuLGLt+umLVqA2stvE78ajUzBRMB0GA1UdDgQWBBSjyOWwKk0r/R6NSEZ3rudqf6FubTAfBgNVHSMEGDAWgBSjyOWwKk0r/R6NSEZ3rudqf6FubTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIFE+uPxlfSockIxOAdw9kfm1QxYpXYd9NXyt48GEgNGwAiEA4akQk1MRfCWrcN3qC826ZMuSPmFnXxDBEoxWdCkBah8=")!)

    private let transcript: CBOR = .array([.null, .null, .utf8String("handover-1")])
    private lazy var itemsRequestBytes: [UInt8] = CBOR.map([
        .utf8String("docType"): .utf8String("org.iso.18013.5.1.mDL"),
        .utf8String("nameSpaces"): .map([.utf8String("org.iso.18013.5.1"): .map([.utf8String("age_over_18"): .boolean(false)])]),
    ]).encode()

    func testSignedRequestVerifiesAndNamesTheReader() throws {
        let request = try ProximityRequestProcessor().process(
            deviceRequestBytes: deviceRequest(readerAuth(transcript)), sessionTranscriptBytes: transcriptBytes(transcript))
        let document = request.requestedDocuments[0]
        XCTAssertTrue(document.isReaderAuthenticated)
        XCTAssertEqual(document.readerAuth?.organisationName, "Test Reader Org")
        XCTAssertEqual(document.readerAuth?.certificateChain, [Data(readerCert).base64EncodedString()])
    }

    func testUnsignedRequestIsNotReaderAuthenticated() throws {
        let request = try ProximityRequestProcessor().process(
            deviceRequestBytes: deviceRequest(nil), sessionTranscriptBytes: transcriptBytes(transcript))
        XCTAssertFalse(request.requestedDocuments[0].isReaderAuthenticated)
        XCTAssertNil(request.requestedDocuments[0].readerAuth)
    }

    func testSignatureFromAnotherSessionIsRefused() {
        let other: CBOR = .array([.null, .null, .utf8String("handover-2")])
        XCTAssertThrowsError(try ProximityRequestProcessor().process(
            deviceRequestBytes: deviceRequest(readerAuth(other)), sessionTranscriptBytes: transcriptBytes(transcript))) {
            XCTAssertTrue($0 is ReaderAuthException)
        }
    }

    func testAlteredSignatureIsRefused() {
        XCTAssertThrowsError(try ProximityRequestProcessor().process(
            deviceRequestBytes: deviceRequest(readerAuth(transcript, alter: true)), sessionTranscriptBytes: transcriptBytes(transcript))) {
            XCTAssertTrue($0 is ReaderAuthException)
        }
    }

    func testExpiredCertificateIsRefused() {
        XCTAssertThrowsError(try ProximityRequestProcessor().process(
            deviceRequestBytes: deviceRequest(readerAuth(transcript, certificate: expiredCert)), sessionTranscriptBytes: transcriptBytes(transcript))) {
            XCTAssertTrue($0 is ReaderAuthException)
        }
    }

    func testWithoutTranscriptTheSignatureIsNotChecked() throws {
        let request = try ProximityRequestProcessor().process(deviceRequestBytes: deviceRequest(readerAuth(transcript, alter: true)))
        XCTAssertFalse(request.requestedDocuments[0].isReaderAuthenticated)
    }

    // MARK: - Helpers

    private func tag24(_ bytes: [UInt8]) -> CBOR { .tagged(CBOR.Tag(rawValue: 24), .byteString(bytes)) }

    private func readerAuth(_ signedTranscript: CBOR, certificate: [UInt8]? = nil, alter: Bool = false) -> CBOR {
        let protectedBytes = CBOR.map([.unsignedInt(1): .negativeInt(6)]).encode()
        let readerAuthentication = CBOR.array([.utf8String("ReaderAuthentication"), signedTranscript, tag24(itemsRequestBytes)]).encode()
        let sigStructure = CBOR.array([.utf8String("Signature1"), .byteString(protectedBytes), .byteString([]),
                                       .byteString(tag24(readerAuthentication).encode())]).encode()
        var signature = [UInt8](try! readerKey.signature(for: Data(sigStructure)).rawRepresentation)
        if alter { signature[10] ^= 0x01 }
        return .array([.byteString(protectedBytes),
                       .map([.unsignedInt(33): .byteString(certificate ?? readerCert)]),
                       .null,
                       .byteString(signature)])
    }

    private func deviceRequest(_ readerAuth: CBOR?) -> [UInt8] {
        let docRequest: CBOR = readerAuth.map {
            .map([.utf8String("itemsRequest"): tag24(itemsRequestBytes), .utf8String("readerAuth"): $0])
        } ?? .map([.utf8String("itemsRequest"): tag24(itemsRequestBytes)])
        return CBOR.map([.utf8String("version"): .utf8String("1.0"),
                         .utf8String("docRequests"): .array([docRequest])]).encode()
    }

    private func transcriptBytes(_ transcript: CBOR) -> [UInt8] { tag24(transcript.encode()).encode() }
}

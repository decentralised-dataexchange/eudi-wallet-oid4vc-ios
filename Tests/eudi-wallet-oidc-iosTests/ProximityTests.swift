import XCTest
import SwiftCBOR
@testable import eudiWalletOidcIos

/// ISO/IEC 18013-5 proximity: reading the DeviceRequest, narrowing IssuerSigned to the disclosed
/// items, and signing over the session transcript exactly as the session layer encoded it.
final class ProximityTests: XCTestCase {

    private func tag24(_ value: CBOR) -> CBOR { .tagged(CBOR.Tag(rawValue: 24), .byteString(value.encode())) }

    private func issuerSignedItem(_ identifier: String, _ value: String) -> CBOR {
        tag24(.map([.utf8String("digestID"): .unsignedInt(0),
                    .utf8String("random"): .byteString([1, 2, 3]),
                    .utf8String("elementIdentifier"): .utf8String(identifier),
                    .utf8String("elementValue"): .utf8String(value)]))
    }

    // MARK: - Request

    func testTheRequestedItemsAndIntentToRetainAreRead() throws {
        let itemsRequest: CBOR = .map([
            .utf8String("docType"): .utf8String("org.iso.18013.5.1.mDL"),
            .utf8String("nameSpaces"): .map([.utf8String("org.iso.18013.5.1"): .map([
                .utf8String("family_name"): .boolean(true),
                .utf8String("age_over_18"): .boolean(false),
            ])]),
        ])
        let deviceRequest: CBOR = .map([
            .utf8String("version"): .utf8String("1.0"),
            .utf8String("docRequests"): .array([.map([.utf8String("itemsRequest"): tag24(itemsRequest)])]),
        ])

        let request = try ProximityRequestProcessor().process(deviceRequestBytes: deviceRequest.encode())

        XCTAssertEqual(request.requestedDocuments.count, 1)
        let document = request.requestedDocuments[0]
        XCTAssertEqual(document.docType, "org.iso.18013.5.1.mDL")
        XCTAssertFalse(document.isReaderAuthenticated)
        XCTAssertEqual(document.requestedItems[MdocItem(namespace: "org.iso.18013.5.1", elementIdentifier: "family_name")], true)
        XCTAssertEqual(document.requestedItems[MdocItem(namespace: "org.iso.18013.5.1", elementIdentifier: "age_over_18")], false)
    }

    // MARK: - Disclosure

    func testOnlyTheDisclosedItemsAreKeptMatchedByNamespace() {
        let nameSpaces: CBOR = .map([
            .utf8String("ns1"): .array([issuerSignedItem("a", "1"), issuerSignedItem("b", "2")]),
            .utf8String("ns2"): .array([issuerSignedItem("a", "3")]),
        ])

        let narrowed = ProximityResponseGenerator.filter(nameSpaces, to: [MdocItem(namespace: "ns1", elementIdentifier: "a")])

        guard case let .map(map)? = narrowed else { return XCTFail("expected a map") }
        XCTAssertEqual(map.count, 1)
        guard case let .array(items)? = map[.utf8String("ns1")] else { return XCTFail("expected ns1") }
        XCTAssertEqual(items, [issuerSignedItem("a", "1")])
    }

    func testNothingMatchingIsNilNotEverything() {
        let nameSpaces: CBOR = .map([.utf8String("ns1"): .array([issuerSignedItem("a", "1")])])
        XCTAssertNil(ProximityResponseGenerator.filter(nameSpaces, to: [MdocItem(namespace: "ns3", elementIdentifier: "x")]))
        XCTAssertNil(ProximityResponseGenerator.filter(nameSpaces, to: []))
    }

    // MARK: - Session transcript

    /// The transcript is signed over as received, even when a re-encoding would differ: here the
    /// handover holds 5 written in the two-byte form (0x18 0x05) a canonical encoder shortens to 0x05.
    func testTheTranscriptIsSignedOverExactlyAsReceived() throws {
        let deviceEngagement = tag24(.map([.unsignedInt(0): .utf8String("1.0")]))
        let eReaderKey = tag24(.map([.unsignedInt(1): .unsignedInt(2)]))
        let inner: [UInt8] = [0x83] + deviceEngagement.encode() + eReaderKey.encode() + [0x81, 0x18, 0x05]
        let transcriptBytes = CBOR.tagged(CBOR.Tag(rawValue: 24), .byteString(inner)).encode()

        let transcript = try SessionTranscript.proximity(sessionTranscriptBytes: transcriptBytes)
        XCTAssertEqual(transcript.bytes, inner)
        XCTAssertNotEqual(encodeCBOR(transcript.array), inner, "the fixture must not survive a re-encoding")

        let names = encodeEmptyDeviceNameSpaces()
        let signed = buildDeviceAuthenticationBytes(sessionTranscript: transcript, docType: "eu.europa.ec.eudi.pid.1",
                                                    deviceNameSpacesBytes: names)
        guard case let .tagged(_, .byteString(authentication))? = SafeCBOR.decode(signed) else { return XCTFail("tag 24") }
        let expected: [UInt8] = [0x84] + CBOR.utf8String("DeviceAuthentication").encode() + inner
            + CBOR.utf8String("eu.europa.ec.eudi.pid.1").encode() + names.encode()
        XCTAssertEqual(authentication, expected)
    }

    func testATranscriptThatIsNotTag24IsRefused() {
        XCTAssertThrowsError(try SessionTranscript.proximity(sessionTranscriptBytes: CBOR.array([.null, .null, .null]).encode())) {
            XCTAssertEqual($0 as? ProximityError, .invalidSessionTranscript)
        }
    }

    // MARK: - Response

    func testADocumentWithoutACredentialIsAnErrorNotAPartialResponse() {
        let inner: [UInt8] = CBOR.array([.null, .null, .null]).encode()
        let transcriptBytes = CBOR.tagged(CBOR.Tag(rawValue: 24), .byteString(inner)).encode()
        let disclosed = DisclosedDocuments(documents: [
            DisclosedDocument(docType: "org.iso.18013.5.1.mDL",
                              disclosedItems: [MdocItem(namespace: "org.iso.18013.5.1", elementIdentifier: "family_name")]),
        ])

        XCTAssertThrowsError(try ProximityResponseGenerator.generateDeviceResponse(
            disclosed: disclosed, credentials: [], sessionTranscriptBytes: transcriptBytes)) {
            XCTAssertEqual($0 as? ProximityError, .noCredential("org.iso.18013.5.1.mDL"))
        }
    }
}

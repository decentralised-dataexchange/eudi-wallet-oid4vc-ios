//
//  ProximityRequestProcessor.swift
//  eudiWalletOidcIos
//

import Foundation

/// Reads an ISO/IEC 18013-5 proximity `DeviceRequest`, already decrypted by the session layer, into
/// what the verifier asks for. Reuses `DeviceRequestParser`, shared with the Digital Credentials API.
public class ProximityRequestProcessor {

    public init() {}

    /// - Parameter sessionTranscriptBytes: the session's `SessionTranscriptBytes`. Given, a DocRequest's
    ///   `readerAuth` is verified (`ReaderAuthVerifier`); without it a `readerAuth` is not checked and the
    ///   document counts as not reader-authenticated.
    /// - Throws: `ReaderAuthException` when a `readerAuth` does not verify: the request must be refused.
    public func process(deviceRequestBytes: [UInt8], sessionTranscriptBytes: [UInt8]? = nil) throws -> ProcessedProximityRequest {
        let parsed = try DeviceRequestParser.parse(cborBytes: deviceRequestBytes)
        let sessionTranscript = try sessionTranscriptBytes.map { try SessionTranscript.proximity(sessionTranscriptBytes: $0).bytes }
        let documents = try parsed.docRequests.map { docRequest -> RequestedDocument in
            var items: [MdocItem: Bool] = [:]
            for (namespace, elements) in docRequest.requestedNamespaces {
                for (element, intentToRetain) in elements {
                    items[MdocItem(namespace: namespace, elementIdentifier: element)] = intentToRetain
                }
            }
            var readerAuth: ReaderAuth?
            if let signature = docRequest.readerAuth, let transcript = sessionTranscript,
               let itemsRequest = docRequest.itemsRequestBytes {
                readerAuth = try ReaderAuthVerifier.verify(readerAuth: signature, sessionTranscript: transcript,
                                                           itemsRequestBytes: itemsRequest)
            }
            return RequestedDocument(docType: docRequest.docType, requestedItems: items,
                                     isReaderAuthenticated: readerAuth != nil, readerAuth: readerAuth)
        }
        return ProcessedProximityRequest(version: parsed.version, requestedDocuments: documents)
    }
}

//
//  ProximityResponseGenerator.swift
//  eudiWalletOidcIos
//

import Foundation
import SwiftCBOR
import OrderedCollections

/// Builds the ISO/IEC 18013-5 `DeviceResponse` for a proximity session: for each disclosed document,
/// the credential's `IssuerSigned` narrowed to the disclosed items and a device signature over the
/// session transcript. The caller encrypts and sends it.
public enum ProximityResponseGenerator {

    /// - Parameters:
    ///   - disclosed: the documents and items the holder agreed to disclose.
    ///   - credentials: the mdoc credentials (base64url `IssuerSigned`) to draw from, each with the id
    ///     of its device key. The first credential of a document's doctype is used.
    ///   - sessionTranscriptBytes: `SessionTranscriptBytes`, `#6.24(bstr .cbor SessionTranscript)`, from
    ///     the session layer. The signature covers the transcript exactly as given.
    /// - Returns: the CBOR-encoded `DeviceResponse`, unencrypted.
    /// - Throws: `ProximityError` when a document has no credential, nothing to disclose, or cannot be
    ///   signed. A partial response is never built.
    public static func generateDeviceResponse(disclosed: DisclosedDocuments,
                                              credentials: [SelectedCredential],
                                              sessionTranscriptBytes: [UInt8]) throws -> [UInt8] {
        let transcript = try SessionTranscript.proximity(sessionTranscriptBytes: sessionTranscriptBytes)
        let documents = try disclosed.documents.map { try document($0, credentials, transcript) }
        return DeviceResponse(version: "1.0", documents: documents, status: 0).toCBOR().encode()
    }

    private static func document(_ disclosed: DisclosedDocument, _ credentials: [SelectedCredential],
                                 _ transcript: SessionTranscript) throws -> Document {
        let mdoc = MDocVpTokenBuilder()
        guard let (selected, issuerAuth) = credentials.lazy.compactMap({ candidate -> (SelectedCredential, CBOR)? in
            guard let issuerAuth = mdoc.getIssuerAuth(credential: candidate.credential),
                  mdoc.getDocTypeFromIssuerAuth(cborData: issuerAuth) == disclosed.docType else { return nil }
            return (candidate, issuerAuth)
        }).first else {
            throw ProximityError.noCredential(disclosed.docType)
        }
        guard let nameSpaces = mdoc.getNameSpaces(credential: selected.credential, query: nil),
              let narrowed = filter(nameSpaces, to: disclosed.disclosedItems) else {
            throw ProximityError.nothingToDisclose(disclosed.docType)
        }

        guard let keyId = selected.keyId, !keyId.isEmpty else { throw ProximityError.noKey(disclosed.docType) }
        let key = SecureEnclaveHandler.presentationKey(keyId)
        _ = key.generateSecureKey()
        guard let privateKey = key.getSecurePrivateKey() else { throw ProximityError.noKey(disclosed.docType) }

        let deviceNameSpaces = encodeEmptyDeviceNameSpaces()
        let authentication = buildDeviceAuthenticationBytes(sessionTranscript: transcript, docType: disclosed.docType,
                                                            deviceNameSpacesBytes: deviceNameSpaces)
        guard let signature = buildDeviceSignatureCoseSign1(deviceAuthenticationBytes: authentication,
                                                            privateKey: privateKey) else {
            throw ProximityError.deviceSignatureFailed(disclosed.docType)
        }
        var deviceAuth: OrderedDictionary<CBOR, CBOR> = [:]
        deviceAuth[.utf8String("deviceSignature")] = signature
        return Document(docType: disclosed.docType,
                        issuerSigned: IssuerSigned(nameSpaces: narrowed, issuerAuth: issuerAuth),
                        deviceSigned: DeviceSigned(nameSpaces: deviceNameSpaces, deviceAuth: .map(deviceAuth)))
    }

    /// Keeps only the disclosed items, matched by namespace and element identifier. Nil when nothing
    /// is left: an empty disclosure is an error, never "everything".
    static func filter(_ nameSpaces: CBOR, to items: [MdocItem]) -> CBOR? {
        guard case let .map(map) = nameSpaces else { return nil }
        let wanted = Dictionary(grouping: items, by: \.namespace).mapValues { Set($0.map(\.elementIdentifier)) }
        var kept: OrderedDictionary<CBOR, CBOR> = [:]
        for (key, value) in map {
            guard case let .utf8String(namespace) = key, let elements = wanted[namespace],
                  case let .array(issuerSignedItems) = value else { continue }
            let matching = issuerSignedItems.filter { item in
                guard case let .tagged(tag, .byteString(bytes)) = item, tag.rawValue == 24,
                      case let .map(decoded)? = SafeCBOR.decode(bytes),
                      case let .utf8String(identifier)? = decoded[.utf8String("elementIdentifier")] else { return false }
                return elements.contains(identifier)
            }
            if !matching.isEmpty { kept[key] = .array(matching) }
        }
        return kept.isEmpty ? nil : .map(kept)
    }
}

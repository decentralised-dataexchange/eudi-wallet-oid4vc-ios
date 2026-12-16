//
//  ProximityModels.swift
//  eudiWalletOidcIos
//
//  Models for ISO/IEC 18013-5 proximity (device retrieval) presentation. The NFC and Bluetooth
//  transport and the session encryption live with the caller; this SDK reads the request and builds
//  the response.
//

import Foundation

/// A single mdoc data element: namespace and element identifier.
public struct MdocItem: Hashable {
    public let namespace: String
    public let elementIdentifier: String

    public init(namespace: String, elementIdentifier: String) {
        self.namespace = namespace
        self.elementIdentifier = elementIdentifier
    }
}

/// One document the verifier asks for, read from the `DeviceRequest`.
public struct RequestedDocument {
    /// The requested doctype, for example `org.iso.18013.5.1.mDL`.
    public let docType: String
    /// Requested elements and, for each, the verifier's `intentToRetain`.
    public let requestedItems: [MdocItem: Bool]
    /// Whether the request carried a `readerAuth` that verified.
    public let isReaderAuthenticated: Bool
    /// Who signed the request, when it was signed and verified; nil otherwise.
    public var readerAuth: ReaderAuth? = nil
}

/// A verified ISO/IEC 18013-5 reader authentication.
public struct ReaderAuth: Equatable {
    /// The reader's `x5chain`, leaf first, base64 DER as in an `x5c` header, for the host's trust list
    /// to decide whether the reader is trusted.
    public let certificateChain: [String]
    /// The leaf certificate subject's O, or its CN.
    public let organisationName: String?
}

/// What the verifier asked for.
public struct ProcessedProximityRequest {
    public let version: String
    public let requestedDocuments: [RequestedDocument]
}

/// One document the holder agreed to disclose: a subset of the requested items.
public struct DisclosedDocument {
    public let docType: String
    public let disclosedItems: [MdocItem]

    public init(docType: String, disclosedItems: [MdocItem]) {
        self.docType = docType
        self.disclosedItems = disclosedItems
    }
}

/// The holder's approved disclosure, used to build the `DeviceResponse`.
public struct DisclosedDocuments {
    public let documents: [DisclosedDocument]

    public init(documents: [DisclosedDocument]) {
        self.documents = documents
    }
}

public enum ProximityError: Error, Equatable {
    /// The session transcript is not `#6.24(bstr .cbor SessionTranscript)`.
    case invalidSessionTranscript
    /// No credential of this doctype was given.
    case noCredential(String)
    /// None of the disclosed items are in the credential.
    case nothingToDisclose(String)
    /// The credential's device key could not be loaded.
    case noKey(String)
    /// The device signature could not be made.
    case deviceSignatureFailed(String)
}
